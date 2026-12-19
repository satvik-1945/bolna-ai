# Raksha: Scam SOS voice agent (Bolna)

India's cyber-fraud helpline, 1930, is often busy. Raksha is a Hinglish voice agent built on **Bolna** that answers instead. It listens to the caller's story, asks sharp counter-questions, researches every company, number, UPI ID and website the caller mentions, live during the call, and gives a verdict with evidence. If money is involved, it files a report.

## How a call works

```mermaid
flowchart LR
    W[Welcome] --> L[listen]
    L -->|first suspicious detail| C["clarify<br/>@analyze_story: NER + red flags<br/>+ 2-3 counter-questions"]
    C -->|answers, max 5 turns| V["verdict<br/>@investigate: our records<br/>+ live web research"]
    V --> R["report<br/>@file_report → SOS ref ID"]
    V --> X[close] --> G[goodbye]
    R --> X
```

1. **Listen.** The caller tells the story in their own words.
2. **Understand** (`analyze_story`). GPT-4.1-mini extracts every entity with the role it played: the impersonated brand, the claimed employer, the platform, the suspect person, phone numbers, UPI IDs, websites, apps and amounts. It also writes 2-3 counter-questions specific to this story, and research starts in the background.
3. **Investigate** (`investigate`). Every entity is researched in parallel:
   - **Our records:** earlier reports by other callers, known scammer personas, a registry of genuine organisations, domain mismatch.
   - **Live web:** company footprint, phone and UPI fraud reports, community reports (Reddit, X, Trustpilot), and domain age via RDAP.
   - Each answer keeps only sentences about that exact entity, so a similarly named real company is never blamed.
4. **Judge.** The agent states what it checked and found, then the risk level, then what to do now.
5. **Report** (`file_report`). A complaint is filed with a reference ID. The dashboard shows a 1930 complaint draft.

## Repo
| Path | What |
|---|---|
| `agent/` | Bolna agent configs: V0 prompt agent and the V2 graph agent (`v1_graph_agent.json`) |
| `backend/app.py` | FastAPI tool endpoints, post-call webhook, dashboard API |
| `backend/analyze.py` | Story understanding: NER and counter-questions |
| `backend/research.py` | Per-entity parallel web research and RDAP domain age |
| `backend/db.py` | SQLite. Callers, incidents, entities and scammer personas are kept separate |
| `backend/dashboard.html` | Live dashboard |
| `docs/` | Design notes |

## Run
```bash
cd backend && pip install -r requirements.txt
echo "OPENAI_API_KEY=sk-..." > .env
uvicorn app:app --port 8000
cloudflared tunnel --url http://localhost:8000   # point the Bolna tool URLs and webhook at this
```

Demo seed data uses a made-up company (Qorvalix Technologies) and phone numbers in the 90000 range. No real company or person is targeted.
