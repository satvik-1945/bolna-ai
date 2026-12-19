"""Scam SOS backend: tool endpoints for the Bolna graph agent, post-call webhook, dashboard."""
import difflib
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Search API keys live in backend/.env (git-ignored): TAVILY_API_KEY=... or OPENAI_API_KEY=...
_env = Path(__file__).parent / ".env"
if _env.exists():
    for line in _env.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

import analyze
import db
import research
import seed

app = FastAPI(title="Scam SOS")
conn = db.connect()
db.init(conn)
seed.run(conn)

RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CONFIRMED_SCAM"]

# Web research takes 5-15 s. lookup_entities starts it in the background so that by the time
# the agent calls web_research a few seconds later, most of the wait is already over.
research_pool = ThreadPoolExecutor(max_workers=4)
pending_research = {}  # call_sid -> Future


def start_research(p: dict):
    payment = p.get("payment_handle", "")
    return research_pool.submit(
        research.research, p.get("fraud_category", "other"), org=p.get("claimed_org", ""),
        website=db.normalise("website", p.get("website", "")), phone=p.get("phone_number", ""),
        upi=payment if "@" in payment else "", app_name=p.get("app_name", ""), person=p.get("person_name", ""),
        location=p.get("location", ""))


async def read_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        form = await request.form()
        body = dict(form)
    if isinstance(body, str):
        body = json.loads(body)
    # Bolna fills unknown %(x)s params with empty strings or the literal "None"
    return {k: ("" if str(v).strip() in {"None", "null"} else str(v).strip()) for k, v in (body or {}).items()}


def get_or_create_incident(call_sid: str, from_number: str = "") -> int:
    call_sid = call_sid or "unknown"
    row = conn.execute("SELECT id FROM incidents WHERE call_sid=?", (call_sid,)).fetchone()
    if row:
        return row["id"]
    caller_id = None
    if from_number:
        conn.execute("INSERT OR IGNORE INTO callers(phone) VALUES(?)", (from_number,))
        caller_id = conn.execute("SELECT id FROM callers WHERE phone=?", (from_number,)).fetchone()["id"]
    cur = conn.execute("INSERT INTO incidents(call_sid, caller_id) VALUES(?,?)", (call_sid, caller_id))
    ref = f"SOS{1000 + cur.lastrowid}"
    conn.execute("UPDATE incidents SET ref=? WHERE id=?", (ref, cur.lastrowid))
    return cur.lastrowid


def record_caller(inc, name="", city=""):
    """The victim is a person too: keep their name and city on the caller record, separate from suspects."""
    if not (name or city):
        return
    row = conn.execute("SELECT caller_id FROM incidents WHERE id=?", (inc,)).fetchone()
    cid = row["caller_id"]
    if not cid:
        cid = conn.execute("INSERT INTO callers(phone) VALUES(NULL)").lastrowid
        conn.execute("UPDATE incidents SET caller_id=? WHERE id=?", (cid, inc))
    conn.execute("UPDATE callers SET name=COALESCE(NULLIF(?,''),name), city=COALESCE(NULLIF(?,''),city) WHERE id=?",
                 (name, city, cid))


def resolve_fuzzy(kind, display):
    """Speech-to-text rarely gets IDs exactly right ("qorvalix.hrdesk@ybl" vs "qorvalixhr desk at ybl").
    Snap to an existing entity if the letters and digits are close enough."""
    value = db.normalise(kind, display)
    if not value or kind not in {"upi", "website", "phone"}:
        return display
    alnum = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
    best, best_ratio = None, 0.0
    for row in conn.execute("SELECT value, display FROM entities WHERE kind=?", (kind,)):
        r = difflib.SequenceMatcher(None, alnum(value), alnum(row["value"])).ratio()
        if r > best_ratio:
            best, best_ratio = row["display"], r
    return best if best and best_ratio >= 0.8 else display


def entity_row(kind, display):
    value = db.normalise(kind, display)
    if not value:
        return None
    return conn.execute("SELECT * FROM entities WHERE kind=? AND value=?", (kind, value)).fetchone()


def find_official_org(name):
    """Match a spoken org name ('fedex courier', 'HDFC') against the official registry."""
    n = db.normalise("organization", name)
    if not n:
        return None
    for row in conn.execute("SELECT * FROM entities WHERE kind='organization' AND official=1"):
        if row["value"] in n or n in row["value"]:
            return row
    return None


def check_entities(p: dict, prefetch: bool = True) -> dict:
    """Record the incident's entities and persona, and check them against our records."""
    inc = get_or_create_incident(p.get("call_sid", ""), p.get("from_number", ""))
    if prefetch:
        pending_research[p.get("call_sid", "")] = start_research(p)
    category = p.get("fraud_category", "other")
    conn.execute(
        "UPDATE incidents SET category=?, channel=?, story=?, amount_asked=?, amount_paid=?, status='researched', "
        "updated_at=CURRENT_TIMESTAMP WHERE id=?",
        (category, p.get("channel"), p.get("story"), p.get("amount_asked"), p.get("amount_paid"), inc),
    )

    findings, score = [], 0
    linked = []  # (entity_id, role)

    # 1. Organisation named by the caller: usually the one being IMPERSONATED, not the scammer.
    org = find_official_org(p.get("claimed_org", ""))
    if p.get("claimed_org"):
        oid = seed.upsert_entity(conn, "organization", org["display"] if org else p["claimed_org"])
        linked.append((oid, "impersonated_org"))
        if org:
            findings.append(f"{org['display']} is a genuine organisation. Rule: {org['official_note']}")

    # 2. Hard identifiers used by the actor.
    payment = p.get("payment_handle", "")
    pay_kind = "upi" if "@" in payment or " at " in payment.lower() else "bank_account"
    for kind, display, role in [
        ("phone", p.get("phone_number", ""), "contact"),
        (pay_kind, payment, "payment_to"),
        ("website", p.get("website", ""), "link"),
        ("app", p.get("app_name", ""), "app"),
    ]:
        if not db.normalise(kind, display):
            continue
        display = resolve_fuzzy(kind, display)
        before = entity_row(kind, display)
        eid = seed.upsert_entity(conn, kind, display)
        conn.execute("UPDATE entities SET last_seen=CURRENT_TIMESTAMP WHERE id=?", (eid,))
        linked.append((eid, role))
        if before and before["official"]:
            findings.append(f"{display} is an official {kind}. {before['official_note']}")
            score -= 2
        elif before and before["report_count"]:
            findings.append(f"This {kind} {display} was already reported {before['report_count']} time(s) by other callers.")
            score += 4

    # 3. Website vs the org's real domain.
    site = db.normalise("website", p.get("website", ""))
    if org and site:
        official_sites = [r["value"] for r in conn.execute(
            "SELECT value FROM entities WHERE kind='website' AND official=1 AND official_note LIKE ?",
            (f"%{org['display']}%",))]
        if official_sites and site not in official_sites:
            findings.append(f"The website {site} is NOT the official {org['display']} website ({official_sites[0]}).")
            score += 3

    # 4. Category red flags from what was asked.
    asked = " ".join([p.get("what_they_asked", ""), p.get("story", "")]).lower()
    flags = {
        "otp": ("They asked for an OTP, PIN or password. No genuine company ever asks for this.", 4),
        "pin": ("They asked for an OTP, PIN or password. No genuine company ever asks for this.", 4),
        "anydesk": ("They asked to install a screen-sharing app. This is a classic takeover scam.", 4),
        "screen": ("They asked to install a screen-sharing app. This is a classic takeover scam.", 4),
        "video call": ("Police or officials never interrogate or arrest anyone over a video call.", 3),
        "arrest": ("Police or officials never interrogate or arrest anyone over a video call.", 3),
        "qr": ("Receiving money never needs scanning a QR code or entering a PIN.", 3),
        "token money": ("Asking 'token money' or a deposit to give a job or a laptop is a scam; genuine employers never charge.", 4),
        "laptop": ("Asking money for a laptop, kit or security deposit before joining is a classic job scam.", 3),
        "registration fee": ("A registration or processing fee to get a job is a classic job scam.", 4),
        "processing fee": ("A registration or processing fee to get a job is a classic job scam.", 4),
        "security deposit": ("Asking money for a laptop, kit or security deposit before joining is a classic job scam.", 3),
        "per task": ("Getting paid per like or per task, then asked to deposit for a bigger task, is the classic task scam.", 4),
        "per like": ("Getting paid per like or per task, then asked to deposit for a bigger task, is the classic task scam.", 4),
        "technical test": ("Charging candidates for a 'technical test', training or placement is a classic fake-consultancy scam.", 4),
        "placement": ("Charging candidates for a 'technical test', training or placement is a classic fake-consultancy scam.", 3),
        "telegram": ("Jobs run through Telegram groups that pay small amounts first are a known task-scam pattern.", 2),
        "welfare task": ("A 'welfare' or 'prepaid' task that needs a deposit before withdrawal is how task scams take the money.", 4),
        "prepaid task": ("A 'welfare' or 'prepaid' task that needs a deposit before withdrawal is how task scams take the money.", 4),
        "fee": ("A fee to get a job, parcel, prize or loan released is a strong scam sign.", 2),
        "deposit": ("A fee to get a job, parcel, prize or loan released is a strong scam sign.", 2),
    }
    seen = set()
    for key, (text, pts) in flags.items():
        if key in asked and text not in seen:
            seen.add(text)
            findings.append(text)
            score += pts
    if p.get("amount_asked") and category in {"job", "delivery", "lottery_prize"} and "fee" not in asked:
        findings.append("They asked for money upfront to release a job, parcel or prize.")
        score += 2

    for eid, role in linked:
        conn.execute("INSERT OR IGNORE INTO incident_entities VALUES(?,?,?)", (inc, eid, role))

    # 5. Persona: the character the scammer played. Reuse one if its identifiers overlap.
    actor_ids = [eid for eid, role in linked if role != "impersonated_org"]
    persona = None
    if actor_ids:
        q = f"SELECT p.* FROM personas p JOIN persona_entities pe ON pe.persona_id=p.id WHERE pe.entity_id IN ({','.join('?' * len(actor_ids))}) LIMIT 1"
        persona = conn.execute(q, actor_ids).fetchone()
    if persona and persona["times_seen"] < 2 and not conn.execute(
            "SELECT 1 FROM incident_personas WHERE persona_id=? AND incident_id!=?", (persona["id"], inc)).fetchone():
        pid, persona = persona["id"], None  # our own persona from earlier in this same call, not a prior report
    else:
        pid = None
    if persona:
        findings.append(
            f"This matches a known scammer persona: '{persona['name_used']}', posing as {persona['claimed_role']} "
            f"from {persona['claimed_org']}. Tactic: {persona['tactics']}.")
        score += 2
        pid = persona["id"]
    elif pid:
        pass
    elif p.get("person_name") or p.get("person_role") or actor_ids:
        pid = conn.execute(
            "INSERT INTO personas(name_used, claimed_role, claimed_org, category, tactics) VALUES(?,?,?,?,?)",
            (p.get("person_name") or "unknown", p.get("person_role"), p.get("claimed_org"), category,
             p.get("what_they_asked")),
        ).lastrowid
    if pid:
        for eid in actor_ids:
            conn.execute("INSERT OR IGNORE INTO persona_entities VALUES(?,?)", (pid, eid))
        conn.execute("INSERT OR IGNORE INTO incident_personas VALUES(?,?)", (inc, pid))

    if category == "job" and (p.get("amount_asked") or any(k in asked for k in ["fee", "deposit", "token", "money", "pay"])):
        findings.append("Any money asked to get a job is a scam, even if a real company with the same name exists: scammers borrow names.")
        score = max(score, 5)
    risk = "LOW" if score <= 0 else "MEDIUM" if score <= 2 else "HIGH" if score <= 6 else "CONFIRMED_SCAM"
    conn.execute("UPDATE incidents SET risk_level=?, reasons=? WHERE id=?", (risk, json.dumps(findings), inc))
    conn.commit()
    return {
        "risk_hint": risk,
        "findings": findings or ["Nothing in our records about these details yet."],
        "note": "Combine these findings with web search results. Speak at most three reasons.",
    }


@app.post("/tools/lookup_entities")
async def lookup_entities(request: Request):
    return check_entities(await read_body(request))


@app.post("/tools/analyze_story")
async def analyze_story(request: Request):
    """Called once the caller has told the whole story: NER, red flags, counter-questions.
    Also records the entities and starts web research in the background."""
    p = await read_body(request)
    story = p.get("story", "")
    call_sid = p.get("call_sid", "")
    prev = conn.execute("SELECT analysis FROM incidents WHERE call_sid=?", (call_sid,)).fetchone()
    already_analysed = bool(prev and prev["analysis"])
    try:
        a = analyze.analyze(story)
    except Exception as e:
        a = {"error": str(e)[:120]}
    flat = {**analyze.to_flat(a, story), "call_sid": p.get("call_sid", ""), "from_number": p.get("from_number", "")}
    check = check_entities(flat)  # records entities + persona, starts research prefetch
    inc = get_or_create_incident(flat["call_sid"])
    conn.execute("UPDATE incidents SET analysis=? WHERE id=?", (json.dumps(a), inc))
    record_caller(inc, a.get("caller_name", ""), a.get("caller_city", ""))
    conn.commit()
    return {
        "scam_type": a.get("category"),
        "entities_understood": {k: a.get(k) for k in
                                ["organizations", "people", "phones", "upi_ids", "websites", "emails", "apps"] if a.get(k)},
        "red_flags": a.get("red_flags", []),
        "counter_questions": a.get("counter_questions", []),
        "safety_urgent": a.get("safety_urgent", False),
        "note": ("Story re-analysed with the new details. Do NOT start over, do not repeat questions already asked; "
                 "continue with the next unanswered question, or move to the verdict if two have been answered."
                 if already_analysed else
                 "Do not give a verdict yet. Ask the counter-questions one at a time, adapting to the answers. "
                 "Research is already running in the background."),
        "records_matched": [f for f in check["findings"] if "reported" in f or "persona" in f],
    }


@app.post("/tools/investigate")
async def investigate(request: Request):
    """Called after the counter-questions: combines our records with the live web research."""
    p = await read_body(request)
    call_sid = p.get("call_sid", "")
    inc = get_or_create_incident(call_sid, p.get("from_number", ""))
    row = conn.execute("SELECT analysis, story FROM incidents WHERE id=?", (inc,)).fetchone()
    a = json.loads(row["analysis"] or "{}")
    if not a or a.get("error") or not a.get("people") or not a.get("organizations"):
        # The agent skipped analyze_story: analyse here so entities, persona and evidence still get recorded.
        try:
            fresh = analyze.analyze(" ".join(x for x in [row["story"] or "", p.get("new_details", ""),
                                                         p.get("claimed_org", ""), p.get("website", "")] if x))
            # keep the counter-questions that were actually asked; take the richer entities
            a = {**fresh, "counter_questions": a.get("counter_questions") or fresh.get("counter_questions")}
            conn.execute("UPDATE incidents SET analysis=? WHERE id=?", (json.dumps(a), inc))
            record_caller(inc, a.get("caller_name", ""), a.get("caller_city", ""))
        except Exception:
            a = {}
    story = " ".join(x for x in [row["story"] or "", p.get("new_details", "")] if x)
    flat = {**analyze.to_flat(a, story), "call_sid": call_sid, "from_number": p.get("from_number", "")}
    # Details learnt from the counter-questions override or fill in the first analysis.
    for k in ["phone_number", "payment_handle", "website", "claimed_org", "amount_paid", "app_name"]:
        if p.get(k):
            flat[k] = p[k]
    new_ids = any(p.get(k) for k in ["phone_number", "payment_handle", "website", "claimed_org", "app_name"])
    check = check_entities(flat, prefetch=False)
    future = (start_research(flat) if new_ids else None) or pending_research.pop(call_sid, None) or start_research(flat)
    try:
        web = future.result(timeout=20)
    except Exception:
        web = {"queries": [], "findings": [], "sources": []}
    conn.execute("UPDATE incidents SET web_research=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (json.dumps(web), inc))
    conn.commit()
    return {
        "risk_hint": check["risk_hint"],
        "our_records": check["findings"],
        "live_web": web["findings"],
        "note": ("Give the verdict with at most three of the strongest reasons from these findings only. "
                 "A real website or good reviews for a company with the same name does NOT make this offer genuine: "
                 "scammers borrow real names. If money was asked to get a job, it is a scam. Never call it official or safe."),
    }


@app.post("/tools/web_research")
async def web_research(request: Request):
    p = await read_body(request)
    inc = get_or_create_incident(p.get("call_sid", ""), p.get("from_number", ""))
    future = pending_research.pop(p.get("call_sid", ""), None) or start_research(p)
    result = future.result()
    conn.execute("UPDATE incidents SET web_research=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (json.dumps(result), inc))
    conn.commit()
    return {"findings": result["findings"],
            "note": "Use only these findings plus lookup_entities findings. Speak at most three reasons."}


@app.post("/tools/file_report")
async def file_report(request: Request):
    p = await read_body(request)
    inc = get_or_create_incident(p.get("call_sid", ""), p.get("from_number", ""))
    row = conn.execute("SELECT caller_id, ref FROM incidents WHERE id=?", (inc,)).fetchone()
    if row["caller_id"] and (p.get("caller_name") or p.get("caller_city")):
        conn.execute("UPDATE callers SET name=COALESCE(NULLIF(?,''),name), city=COALESCE(NULLIF(?,''),city) WHERE id=?",
                     (p.get("caller_name"), p.get("caller_city"), row["caller_id"]))
    conn.execute(
        "UPDATE incidents SET status='reported', risk_level=COALESCE(NULLIF(?,''),risk_level), "
        "amount_paid=COALESCE(NULLIF(?,''),amount_paid), payment_mode=?, incident_date=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        (p.get("risk_level"), p.get("amount_paid"), p.get("payment_mode"), p.get("incident_date"), inc),
    )
    if p.get("summary"):
        conn.execute("UPDATE incidents SET story=? WHERE id=?", (p["summary"], inc))
    conn.execute(
        "UPDATE entities SET report_count=report_count+1 WHERE official=0 AND kind!='organization' AND id IN "
        "(SELECT entity_id FROM incident_entities WHERE incident_id=?)", (inc,))
    conn.execute(
        "UPDATE personas SET times_seen=times_seen+1 WHERE id IN (SELECT persona_id FROM incident_personas WHERE incident_id=?)",
        (inc,))
    conn.commit()
    spoken = " ".join(row["ref"].replace("SOS", ""))
    return {"reference_id": row["ref"], "say_reference_as": f"S O S {spoken}"}


@app.post("/webhook")
async def webhook(request: Request):
    p = await request.json()
    tel = p.get("telephony_data") or {}
    call_sid = tel.get("provider_call_id") or p.get("id")
    inc = get_or_create_incident(call_sid, (p.get("context_details") or {}).get("recipient_phone_number") or tel.get("to_number") or "")
    conn.execute(
        "UPDATE incidents SET transcript=?, recording_url=?, status=CASE WHEN status='reported' THEN status "
        "WHEN ?='completed' THEN 'closed' ELSE status END, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        (p.get("transcript"), tel.get("recording_url"), p.get("status"), inc),
    )
    conn.commit()
    return {"ok": True}


@app.get("/api/state")
def state():
    incidents = []
    for i in conn.execute(
            "SELECT i.*, c.name AS caller_name, c.city AS caller_city, c.phone AS caller_phone "
            "FROM incidents i LEFT JOIN callers c ON c.id=i.caller_id ORDER BY i.id DESC LIMIT 30"):
        d = dict(i)
        d["reasons"] = json.loads(d["reasons"] or "[]")
        d["web_research"] = json.loads(d["web_research"] or "null")
        d["analysis"] = json.loads(d["analysis"] or "null")
        d["entities"] = [dict(r) for r in conn.execute(
            "SELECT e.kind, e.display, e.official, e.report_count, ie.role FROM incident_entities ie "
            "JOIN entities e ON e.id=ie.entity_id WHERE ie.incident_id=?", (i["id"],))]
        d["personas"] = [dict(r) for r in conn.execute(
            "SELECT p.* FROM incident_personas ip JOIN personas p ON p.id=ip.persona_id WHERE ip.incident_id=?", (i["id"],))]
        incidents.append(d)
    personas = []
    for p in conn.execute("SELECT * FROM personas ORDER BY times_seen DESC, id DESC"):
        d = dict(p)
        d["entities"] = [dict(r) for r in conn.execute(
            "SELECT e.kind, e.display, e.report_count FROM persona_entities pe JOIN entities e ON e.id=pe.entity_id "
            "WHERE pe.persona_id=?", (p["id"],))]
        personas.append(d)
    watchlist = [dict(r) for r in conn.execute(
        "SELECT kind, display, report_count, last_seen FROM entities WHERE official=0 AND kind!='organization' "
        "AND report_count>0 ORDER BY report_count DESC")]
    callers = [dict(r) for r in conn.execute(
        "SELECT c.name, c.city, c.phone, COUNT(i.id) AS calls, MAX(i.risk_level) AS risk, MAX(i.ref) AS last_ref, "
        "MAX(i.amount_asked) AS amount_asked, MAX(i.category) AS category FROM callers c "
        "JOIN incidents i ON i.caller_id=c.id WHERE c.name IS NOT NULL OR i.analysis IS NOT NULL "
        "GROUP BY c.id ORDER BY MAX(i.id) DESC")]
    return {"incidents": incidents, "personas": personas, "watchlist": watchlist, "callers": callers}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (Path(__file__).parent / "dashboard.html").read_text()
