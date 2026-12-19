"""SQLite store for Scam SOS.

Separation of concerns:
- callers:    the victim who called us (never mixed with scammer data)
- incidents:  one per call; what happened, category, verdict
- entities:   hard identifiers the scam used (phone, upi, website, bank_account, app)
              plus organisations named on the call (real or fake)
- personas:   the character the scammer played ("Rahul from FedEx delivery")
- persona_entities / incident_entities: links, with the role each entity played
"""
import re
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "scam_sos.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS callers (
  id INTEGER PRIMARY KEY,
  phone TEXT UNIQUE,
  name TEXT,
  city TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  ref TEXT UNIQUE,
  call_sid TEXT UNIQUE,
  caller_id INTEGER REFERENCES callers(id),
  category TEXT,
  channel TEXT,
  story TEXT,
  amount_asked TEXT,
  amount_paid TEXT,
  payment_mode TEXT,
  incident_date TEXT,
  risk_level TEXT,
  reasons TEXT,
  web_research TEXT,                      -- JSON: queries, findings, sources
  analysis TEXT,                          -- JSON: NER entities, red flags, counter-questions
  status TEXT DEFAULT 'in_call',          -- in_call | researched | reported | closed
  transcript TEXT,
  recording_url TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS entities (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,                     -- phone | upi | website | bank_account | app | organization
  value TEXT NOT NULL,                    -- normalised
  display TEXT,
  official INTEGER DEFAULT 0,             -- 1 = verified genuine (seeded registry)
  official_note TEXT,
  report_count INTEGER DEFAULT 0,
  first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
  last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(kind, value)
);
CREATE TABLE IF NOT EXISTS personas (
  id INTEGER PRIMARY KEY,
  name_used TEXT,
  claimed_role TEXT,                      -- "delivery executive", "HR recruiter", "CBI officer"
  claimed_org TEXT,                       -- who they pretended to be from
  category TEXT,
  tactics TEXT,
  times_seen INTEGER DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS persona_entities (
  persona_id INTEGER REFERENCES personas(id),
  entity_id INTEGER REFERENCES entities(id),
  PRIMARY KEY (persona_id, entity_id)
);
CREATE TABLE IF NOT EXISTS incident_entities (
  incident_id INTEGER REFERENCES incidents(id),
  entity_id INTEGER REFERENCES entities(id),
  role TEXT,                              -- impersonated_org | contact | payment_to | link | app
  PRIMARY KEY (incident_id, entity_id, role)
);
CREATE TABLE IF NOT EXISTS incident_personas (
  incident_id INTEGER REFERENCES incidents(id),
  persona_id INTEGER REFERENCES personas(id),
  PRIMARY KEY (incident_id, persona_id)
);
"""


def connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def normalise(kind, raw):
    v = (raw or "").strip().lower()
    if not v or v in {"na", "n/a", "none", "unknown", "nahi pata", "not known", "null"}:
        return ""
    if kind == "phone":
        digits = re.sub(r"\D", "", v)
        return digits[-10:] if len(digits) >= 10 else digits
    if kind == "website":
        v = re.sub(r"^https?://", "", v)
        v = re.sub(r"^www\.", "", v)
        return v.split("/")[0].replace(" dot ", ".").replace(" ", "")
    if kind == "upi":
        return v.replace(" at ", "@").replace(" ", "")
    if kind == "bank_account":
        return re.sub(r"\D", "", v)
    return re.sub(r"\s+", " ", v)
