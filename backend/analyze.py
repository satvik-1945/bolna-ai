"""Story understanding: NER + scam-type + red flags + counter-questions, from the caller's full story.

The voice agent listens to the whole story first and hands a summary here. We extract every
entity with the role it played, so research targets the right thing (a courier named in a
delivery scam is usually being impersonated; the phone number and UPI ID are the actor), and
we generate the few counter-questions whose answers would most change the verdict.
"""
import json
import os

from research import _post

SYSTEM = """You analyse a scam-helpline call in India. Input: the caller's story (may be Hinglish, may be partial).
Return ONLY a JSON object with these keys:
- "category": one of delivery, job, bank, authority, investment, marketplace, other, genuine_likely
  (pay-per-like / pay-per-task / Telegram tasks = job)
- "organizations": [{"name", "role": "impersonated" | "claimed_employer" | "platform" | "real_bank" | "other"}]
- "people": [{"name", "claimed_role", "claimed_org"}]   (the suspect characters, e.g. the HR or officer; never the caller)
- "caller_name": the caller's own name if they said it (or the victim's name if calling for someone else), or ""
- "caller_city": the caller's city if said, or ""
- "phones": [string], "upi_ids": [string], "websites": [string], "emails": [string]
- "apps": [string] only apps they were asked to install or invest through (AnyDesk, a trading or loan app). Never
  WhatsApp, Telegram, SMS or the phone itself: those are the channel.
- "location": city and area where the suspect claims to be or asked the caller to come (e.g. "Marathahalli, Bangalore"), or ""
- "amount_asked": string digits or "", "amount_paid": string digits or ""
- "channel": how they were contacted (call, WhatsApp, SMS, email, Telegram, video call, in person)
- "red_flags": [short English phrases actually present in the story]
- "unknowns": [what is still unclear and matters for the verdict]
- "counter_questions": 2 or 3 questions in natural Hinglish (Hindi in Devanagari, English words in Latin), the ones
  whose answers would most change the verdict or reveal the scam, specific to THIS story. Not a generic checklist.
  Ask about facts the caller knows (what exactly happened, who said what, how, where the money goes), never advice
  disguised as a question ("did you check their website?") and never yes/no questions the caller can't judge.
  Good examples: "क्या आपने कोई interview दिया था, या सीधे offer आ गया?", "ये email company के official domain से आया या gmail से?",
  "उन्होंने पैसे किसी company account में माँगे या किसी के personal UPI पर?"
  Bad (never ask these): "क्या आपने official information चेक की है?", "क्या terms and conditions थे?", "क्या आपने verify किया?"
  Better: "Offer से पहले किसी ने आपके भाई का interview लिया था?", "ये deposit किसके नाम के account में जा रहा है?",
  "उन्होंने जल्दी पैसे भेजने का pressure डाला, जैसे आज ही नहीं तो offer cancel?"
  Never ask for OTP, PIN, passwords or card numbers. Do not ask about things the caller already said.
- Only if a website, UPI ID or phone number actually appears in the story, the FIRST counter-question must read that ID back and ask the caller to
  confirm or spell it, e.g. "Website का नाम मैंने 'aap laptop dot link' सुना, क्या आप इसे letter by letter बता सकते हैं?"
  Speech-to-text often splits brand-like words ("app top" heard as "आप लैपटॉप"), so never trust an unusual ID unconfirmed.
  Never ask the caller to spell or repeat a message, a name of a person, or anything that is not an ID.
- Never ask the caller to judge something ("क्या payment official लगती है?"); ask only for facts.
- "safety_urgent": true only if the suspect is on the line right now, money is being sent right now, or there is a threat
- "preliminary_risk": LOW, MEDIUM, HIGH or CONFIRMED_SCAM
Normalise spoken IDs: "at the rate" -> "@", "dot" -> ".", digits as digits, Devanagari spellings of English words to Latin."""


def analyze(story: str) -> dict:
    if not os.environ.get("OPENAI_API_KEY"):
        return {}
    data = _post("https://api.openai.com/v1/chat/completions", {
        "model": "gpt-4.1-mini",
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": story}],
    }, {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"}, timeout=10)
    return json.loads(data["choices"][0]["message"]["content"])


CHANNEL_APPS = {"whatsapp", "telegram", "sms", "phone", "call", "email", "gmail", "instagram", "facebook"}


def to_flat(a: dict, story: str) -> dict:
    """Map the analysis onto the flat fields check_entities() and research() take."""
    first = lambda k: (a.get(k) or [""])[0]
    orgs = a.get("organizations") or []
    # Platforms (YouTube, Telegram, Instagram) are where the scam happens, not who runs it: never research them as suspects.
    org = next((o["name"] for o in orgs if o.get("role") in {"impersonated", "claimed_employer", "real_bank"}), "")
    person = (a.get("people") or [{}])[0]
    return {
        "fraud_category": a.get("category", "other"),
        "story": story,
        "channel": a.get("channel", ""),
        "claimed_org": org,
        "person_name": person.get("name", ""),
        "person_role": person.get("claimed_role", ""),
        "phone_number": first("phones"),
        "payment_handle": first("upi_ids"),
        "website": first("websites") or (first("emails").split("@")[-1] if first("emails") else ""),
        "location": a.get("location", ""),
        "app_name": next((x for x in a.get("apps") or [] if x.lower() not in CHANNEL_APPS), ""),
        "amount_asked": a.get("amount_asked", ""),
        "amount_paid": a.get("amount_paid", ""),
        "what_they_asked": ", ".join(a.get("red_flags") or []),
    }
