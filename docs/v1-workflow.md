# V1: Live entity-check workflow

Bolna graph agent **Raksha - Scam SOS (V1 graph)** · ID `561bbc92-3583-43d4-986c-b79aa9df25a8` · full config in `agent/v1_graph_agent.json`

## Flow

```mermaid
flowchart TD
    W[Welcome] --> I[intake<br/>safety + what happened]
    I -->|police / CBI / digital arrest| A[collect_authority]
    I -->|courier / parcel| D[collect_delivery]
    I -->|job / recruiter fee| J[collect_job]
    I -->|bank / KYC / OTP| B[collect_bank]
    I -->|trading / crypto group| V[collect_investment]
    I -->|caller is seller, buyer QR| M[collect_marketplace]
    I -->|anything else| O[collect_other]
    A & D & J & B & V & M & O --> R[research<br/>@lookup_entities + web search<br/>→ risk + 3 reasons]
    D & J & B & A & V & M -.caller corrects story.-> I
    R -->|money lost / wants report| P[report<br/>read back → @file_report → ref id]
    R -->|no loss| C[close<br/>next steps]
    P --> C
    C -->|another case| I
    C -->|done| G[goodbye static → end_call]
```

## Why intent first: the research target changes per scam type

| Category | Who the real suspect is | Entities collected | Research focus |
|---|---|---|---|
| delivery | the **person + number/UPI**, not FedEx (FedEx is impersonated) | courier claimed, person name, phone, UPI/link, amount | suspect number/UPI + "scam"; courier's official policy |
| job | the **company claim** is the bait | company, website/email domain, recruiter, fee, UPI | official careers domain, "charges fees?" |
| bank | the **ask** (OTP, KYC link, app) | bank, number, link, app, what was asked | bank's OTP/KYC policy |
| authority | **officer persona + account** | agency, officer name/rank, number, video app, account | agency's "digital arrest" advisory |
| investment | the **platform/group** | app/site, group, person, returns, UPI | SEBI registration, scam reports |
| marketplace | the **buyer** (caller is the seller) | platform, buyer name/claimed job, number, UPI, ask | buyer number + "scam" |

## Data model (backend/db.py): separation of concerns

```mermaid
erDiagram
    CALLER ||--o{ INCIDENT : reports
    INCIDENT ||--o{ INCIDENT_ENTITY : "role: impersonated_org / contact / payment_to / link / app"
    ENTITY ||--o{ INCIDENT_ENTITY : ""
    INCIDENT ||--o{ INCIDENT_PERSONA : ""
    PERSONA ||--o{ INCIDENT_PERSONA : ""
    PERSONA ||--o{ PERSONA_ENTITY : uses
    ENTITY ||--o{ PERSONA_ENTITY : ""
```

- **Caller**: the victim. Never mixed with suspect data.
- **Incident**: one call: category, story, risk, reasons, transcript.
- **Entity**: a hard identifier (phone, UPI, website, bank account, app) or an organisation. `official=1` means it is in the genuine-org registry; `report_count` is the number of reports across callers.
- **Persona**: the character the scammer played ("Rahul, FedEx delivery executive"), linked to the identifiers it used. A new call that reuses any identifier is matched to the same persona.

## Endpoints

| Endpoint | Called by | Does |
|---|---|---|
| `POST /tools/lookup_entities` | `research` node | Upserts entities, persona and incident; returns `risk_hint` + findings (official registry, prior reports, domain mismatch, red flags, persona match) |
| `POST /tools/file_report` | `report` node | Finalises the incident, bumps report counts, returns a reference ID like `SOS1001` |
| `POST /webhook` | Bolna post-call | Saves the transcript and recording |
| `GET /` | browser | Live dashboard: incidents, personas, watchlist, 1930 complaint draft |

## Run

```bash
cd backend && pip install -r requirements.txt
uvicorn app:app --port 8000
cloudflared tunnel --url http://localhost:8000   # update the tool URLs + webhook in Bolna if the tunnel URL changes
```

Demo seed data (`seed.py`): a registry of genuine organisations that scammers impersonate, plus earlier reports for a made-up company (Qorvalix Technologies, with no registered domain and no web presence), a fake courier number and UPI ID, and a fake CBI number. All phone numbers are in the 90000 range so no real person is labelled a scammer. No real company is targeted.
