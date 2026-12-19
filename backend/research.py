"""Live web research for the research node.

The search target depends on the scam type: a delivery scam is run by the person behind a
phone number or UPI ID (the courier is only impersonated), a job scam hides behind a
company name and a look-alike website, and so on. plan_queries() encodes that.

Providers, picked by which key is set: TAVILY_API_KEY, then OPENAI_API_KEY.
Domain age via RDAP needs no key and always runs.
"""
import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

TIMEOUT = 7          # RDAP
SEARCH_TIMEOUT = 12  # a web search via OpenAI takes ~6 s


def _post(url, payload, headers, timeout=SEARCH_TIMEOUT):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


# Organisations in these categories are usually real brands being impersonated: research their
# official policy. Elsewhere the organisation itself is the suspect: research its digital footprint.
IMPERSONATED = {"delivery", "bank", "authority"}


def plan_queries(category, org="", website="", phone="", upi="", app_name="", person="", location=""):
    """One targeted query per entity, most telling first. They run in parallel."""
    q = []  # (query, key that a relevant answer must mention)
    if org:
        if category in IMPERSONATED:
            q.append((f"{org} official advisory: do they ever ask for payment, OTP or fees over a call or UPI", org.split()[0]))
        else:
            q.append((f"{org} {location} company official website, registration and reviews India".replace("  ", " "), org.split()[0]))
    # Victims post first on Reddit, X and complaint sites, long before any official advisory.
    suspect = (app_name or (org if category not in IMPERSONATED else "") or website)
    if suspect:
        q.append((f"\"{suspect}\" {location} scam complaints victims Reddit OR Twitter OR LinkedIn OR Trustpilot India".replace("  ", " "),
                  suspect.split()[0].split(".")[0]))
    # Speech-to-text mangles brand names ("Nexhire" heard as "Next Hire"), and scammers rename often.
    # The place and the pattern survive both, so search for reports of this scam pattern at this location.
    if location and category in {"job", "other", "investment"}:
        place = location.split(",")[0].strip()
        q.insert(1, (f"fake job consultancy {location} interview fee technical test scam reports Reddit LinkedIn {org}".strip(),
                     place.split()[0]))
    if phone:
        q.append((f"{phone} fraud scam complaints", re.sub(r"\D", "", phone)[-6:]))
    if upi:
        q.append((f"{upi} UPI fraud complaints", upi.split("@")[0]))
    if website:
        q.append((f"{website} scam reviews", website.split(".")[0]))
    if app_name:
        q.append((f"{app_name} app SEBI registered or scam reports", app_name.split()[0]))
    if category == "authority" and not org:
        q.append(("digital arrest scam advisory India police CBI", ""))
    if category == "marketplace":
        q.append(("buyer sends QR code to receive money scam India", ""))
    if not q:
        q.append((" ".join(x for x in [person, "scam India"] if x), ""))
    return [(x.strip(), k.lower()) for x, k in q if x.strip()][:5]


def _tavily(query):
    data = _post("https://api.tavily.com/search", {
        "api_key": os.environ["TAVILY_API_KEY"], "query": query, "max_results": 3,
        "include_answer": True, "search_depth": "basic"}, {})
    sources = [r["url"] for r in data.get("results", [])][:3]
    return {"query": query, "answer": (data.get("answer") or "")[:500], "sources": sources}


def _openai(query):
    data = _post("https://api.openai.com/v1/responses", {
        "model": "gpt-4.1-mini",
        "tools": [{"type": "web_search_preview", "user_location": {"type": "approximate", "country": "IN"}}],
        "input": ("Search the web and answer in two short factual sentences, India context. Only report facts about the "
                  "exact names, numbers or IDs in the query; never substitute a similarly named company. Repeat the exact "
                  "name in every sentence. Prefer concrete evidence: number of victim reports and where (Reddit, X, "
                  "Trustpilot, consumer forums), ratings, and any RBI, SEBI, police or court action, including action "
                  "against the company behind it. If a similarly named but different real company exists elsewhere, say so in one "
                  f"sentence and keep the focus on the one at the location in the query. If nothing matches exactly, say no reports were found for it. Query: {query}"),
    }, {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
    text, sources = "", []
    for item in data.get("output", []):
        for c in item.get("content", []) or []:
            if c.get("type") == "output_text":
                text += c.get("text", "")
                sources += [a["url"].split("?utm_source")[0] for a in c.get("annotations", []) if a.get("url")]
    text = re.sub(r"\s*\(\[[^\]]*\]\([^)]*\)\)", "", text)  # drop inline markdown citations
    return {"query": query, "answer": text.strip()[:500], "sources": sources[:3]}


def search(query):
    try:
        if os.environ.get("TAVILY_API_KEY"):
            return _tavily(query)
        if os.environ.get("OPENAI_API_KEY"):
            return _openai(query)
    except Exception as e:  # never break the call over a search failure
        return {"query": query, "answer": "", "sources": [], "error": str(e)[:120]}
    return None


def domain_age(domain):
    """RDAP lookup: when was this domain registered? No key needed."""
    if not domain or "." not in domain:
        return None
    try:
        with urllib.request.urlopen(f"https://rdap.org/domain/{domain}", timeout=TIMEOUT) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return f"The website {domain} is not a registered domain at all."
        return None
    except Exception:
        return None
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            days = (datetime.now(timezone.utc) - created).days
            if days < 180:
                return f"The website {domain} was registered only {days} days ago. Brand-new websites are a scam sign."
            return f"The website {domain} has existed for {days // 365} years."
    return None


def research(category, org="", website="", phone="", upi="", app_name="", person="", location=""):
    planned = plan_queries(category, org, website, phone, upi, app_name, person, location)
    queries = [q for q, _ in planned]
    with ThreadPoolExecutor(max_workers=6) as ex:
        age = ex.submit(domain_age, website)
        results = list(ex.map(search, queries))
    for r, (_, key) in zip(results, planned):
        if r is None:
            continue
        # Search answers drift to similarly named companies or other people's numbers. Keep only
        # sentences about this exact entity; if none survive, that absence is itself the finding.
        if key and r.get("answer"):
            kept = [s for s in re.split(r"(?<=[.!?])\s+", r["answer"]) if key in s.lower()]
            r["answer"] = " ".join(kept)
        if key and not r.get("answer") and not r.get("error"):
            r["answer"] = (f"No online presence was found for {org}. A genuine company would have an official website."
                           if org and key == org.split()[0].lower() and category not in IMPERSONATED
                           else f"No public reports found online about {r['query'].split(' ')[0]}.")
    results = [r for r in results if r]
    findings = [r["answer"] for r in results if r.get("answer")]
    if age.result():
        findings.insert(0, age.result())
    return {
        "queries": queries,
        "findings": findings or ["Live search found nothing specific about these details."],
        "sources": [s for r in results for s in r.get("sources", [])][:6],
        "search_enabled": bool(os.environ.get("TAVILY_API_KEY") or os.environ.get("OPENAI_API_KEY")),
    }
