"""Seed data: a registry of genuine organisations, plus a few scam entities
reported by "earlier callers" so the demo can show cross-caller memory."""
import os

import db

# Genuine organisations people get impersonated as. The note is what the agent can say.
OFFICIAL_ORGS = [
    ("FedEx", "fedex.com", "FedEx never asks for customs or delivery fees over a phone call or a personal UPI ID, and never involves police on a video call."),
    ("Blue Dart", "bluedart.com", "Blue Dart never asks for payment to a personal UPI ID to release a parcel."),
    ("India Post", "indiapost.gov.in", "India Post never sends SMS links asking to pay for a held parcel."),
    ("Amazon", "amazon.in", "Amazon never asks for OTP or payment over a call to process refunds."),
    ("Flipkart", "flipkart.com", "Flipkart refunds go only to the original payment method; no app install or QR needed."),
    ("HDFC Bank", "hdfcbank.com", "HDFC Bank never asks for OTP, PIN or remote-access apps; KYC is done in branch or the official app."),
    ("SBI", "onlinesbi.sbi", "SBI never asks for OTP or KYC updates through SMS links."),
    ("ICICI Bank", "icicibank.com", "ICICI Bank never asks for OTP or card details over a call."),
    ("CBI", "cbi.gov.in", "The CBI never conducts 'digital arrest' or interrogation over a video call, and never asks for money."),
    ("Mumbai Police", "mumbaipolice.gov.in", "Police never arrest anyone over a video call or ask for money to settle a case."),
    ("TRAI", "trai.gov.in", "TRAI never calls to disconnect numbers or transfers calls to police."),
    ("Indian Customs", "cbic.gov.in", "Indian Customs never calls individuals to collect duty via UPI."),
    ("Electricity Board", "", "Electricity boards never ask to pay through a personal number to avoid disconnection tonight."),
]

# DEMO DATA. Entities "reported earlier" by other callers: (kind, display, report_count, category).
# Qorvalix Technologies is a made-up company (no registered domain, no web presence). Phone
# numbers use the 90000 range so no real person's number is labelled a scammer.
PRIOR_REPORTS = [
    ("upi", "qorvalix.hrdesk@ybl", 2, "job"),
    ("website", "qorvalix-careers.in", 1, "job"),
    ("phone", "+91 90000 11122", 3, "delivery"),
    ("upi", "fedexcustoms.help@ybl", 2, "delivery"),
    ("phone", "+91 90000 33344", 4, "authority"),
]

PRIOR_PERSONAS = [
    # name_used, claimed_role, claimed_org, category, tactics, linked entity displays
    ("Neha Verma", "HR recruiter", "Qorvalix Technologies", "job",
     "WhatsApp job offer, asks a 'refundable laptop deposit' of two thousand rupees",
     [("upi", "qorvalix.hrdesk@ybl"), ("website", "qorvalix-careers.in")]),
    ("Rahul", "FedEx delivery executive", "FedEx", "delivery",
     "Says parcel is held, asks a small customs fee via UPI, then escalates to 'police case'",
     [("phone", "+91 90000 11122"), ("upi", "fedexcustoms.help@ybl")]),
    ("Inspector Vikram Singh", "CBI officer", "CBI", "authority",
     "Video call 'digital arrest', claims parcel had drugs, demands money to 'verify accounts'",
     [("phone", "+91 90000 33344")]),
]


def upsert_entity(conn, kind, display, **fields):
    value = db.normalise(kind, display)
    if not value:
        return None
    conn.execute(
        "INSERT INTO entities(kind, value, display) VALUES(?,?,?) ON CONFLICT(kind, value) DO NOTHING",
        (kind, value, display),
    )
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE entities SET {sets} WHERE kind=? AND value=?", (*fields.values(), kind, value))
    return conn.execute("SELECT id FROM entities WHERE kind=? AND value=?", (kind, value)).fetchone()["id"]


def run(conn):
    if conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]:
        return
    for name, domain, note in OFFICIAL_ORGS:
        upsert_entity(conn, "organization", name, official=1, official_note=note)
        if domain:
            upsert_entity(conn, "website", domain, official=1, official_note=f"Official website of {name}.")
    # Demo history is opt-in (SEED_DEMO=1): by default personas and the watchlist build live from real calls.
    if os.environ.get("SEED_DEMO") != "1":
        conn.commit()
        return
    for kind, display, count, _ in PRIOR_REPORTS:
        upsert_entity(conn, kind, display, report_count=count)
    for name, role, org, cat, tactics, links in PRIOR_PERSONAS:
        cur = conn.execute(
            "INSERT INTO personas(name_used, claimed_role, claimed_org, category, tactics, times_seen) VALUES(?,?,?,?,?,2)",
            (name, role, org, cat, tactics),
        )
        for kind, display in links:
            eid = upsert_entity(conn, kind, display)
            conn.execute("INSERT OR IGNORE INTO persona_entities VALUES(?,?)", (cur.lastrowid, eid))
    conn.commit()
