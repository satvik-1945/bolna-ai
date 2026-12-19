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


def plan_queries(category, org="", website="", phone="", upi="", app_name="", person=""):
    q = []
    if category == "job":
        if org:
            q.append(f"{org} official careers do they charge candidates any fee")
        if website:
            q.append(f"{website} fake job scam")
    elif category == "delivery":
        if phone:
            q.append(f"{phone} scam call courier")
        if upi:
            q.append(f"{upi} UPI fraud")
        q.append(f"{org or 'courier'} customs fee call scam India official advisory")
    elif category == "bank":
        q.append(f"{org or 'bank'} never asks OTP KYC update link official advisory")
    elif category == "authority":
        q.append(f"{org or 'police'} digital arrest scam advisory India")
    elif category == "investment":
        if app_name or website:
            q.append(f"{app_name or website} SEBI registered or scam")
    elif category == "marketplace":
        if phone:
            q.append(f"{phone} OLX army officer scam")
        q.append("buyer sends QR code to receive money scam India")
    else:
        q.append(" ".join(x for x in [org, person, phone, upi, website, "scam"] if x))
    # One query keeps the caller waiting ~6 s instead of timing out; the first is the most targeted.
    return [x.strip() for x in q if x.strip()][:1]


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
                  "exact names, numbers or IDs in the query; never substitute a similarly named company. If nothing "
                  f"matches exactly, say that no online presence was found for it. Query: {query}"),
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


def research(category, org="", website="", phone="", upi="", app_name="", person=""):
    queries = plan_queries(category, org, website, phone, upi, app_name, person)
    with ThreadPoolExecutor(max_workers=3) as ex:
        age = ex.submit(domain_age, website)
        results = [r for r in ex.map(search, queries) if r]
    findings = [r["answer"] for r in results if r.get("answer")]
    # Search engines "correct" unknown names to similar real companies. Never let a real
    # company's facts stand in for an unknown one: no exact-name match means no footprint.
    if org and category == "job":
        key = org.split()[0].lower()
        if not any(key in f.lower() for f in findings):
            findings = [f"No online presence was found for {org}. A genuine company would have an official website and careers page."]
    if age.result():
        findings.insert(0, age.result())
    return {
        "queries": queries,
        "findings": findings or ["Live search found nothing specific about these details."],
        "sources": [s for r in results for s in r.get("sources", [])][:4],
        "search_enabled": bool(os.environ.get("TAVILY_API_KEY") or os.environ.get("OPENAI_API_KEY")),
    }
