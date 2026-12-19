# V2: listener → investigator → judge

Same Bolna agent ID as V1 (`561bbc92-3583-43d4-986c-b79aa9df25a8`), renamed **Raksha - Scam SOS (V2 listener)**.
V1 felt like a checklist: it asked for the company name, email and website the moment it heard "job".
V2 hears the whole story first, then asks counter-questions written for that story.

```mermaid
flowchart TD
    W["Welcome: आराम से पूरी बात बताइए, मैं सुन रही हूँ"] --> L[listen<br/>only 'जी', 'हम्म, फिर?'<br/>no questions, no facts]
    L -->|story finished| C[clarify<br/>@analyze_story → NER + red flags + counter-questions<br/>research starts in background]
    C -->|2-3 answers| V[verdict<br/>@investigate → our records + live web<br/>risk + 2-3 case-specific reasons]
    V -->|loss / wants report| R[report → @file_report]
    V -->|no| X[close]
    R --> X --> G[goodbye]
```

## Tools (backend)
| Tool | Node | What it does |
|---|---|---|
| `analyze_story` | clarify | GPT-4.1-mini, JSON mode: NER for organisations (with role: impersonated / claimed employer / platform), people (claimed role and org), phones, UPI IDs, websites, emails, apps, amounts. Also red flags, unknowns, 2-3 counter-questions for this story, and a safety flag. Records entities and persona, and starts research |
| `investigate` | verdict | Merges answers, checks our records (earlier reports, personas, genuine-org registry, domain mismatch) and collects the live web results |
| `file_report` | report | Files the complaint, returns the reference ID |

## Research fan-out (`research.py`)
One query per entity, in parallel: company footprint (or official policy if the company is impersonated), phone fraud reports, UPI fraud reports, website reviews, app SEBI status, plus RDAP domain age.
Each answer keeps only the sentences that mention that exact entity, so similarly named real companies and other people's numbers never leak into a verdict. When nothing survives, the finding is "no online presence".

## Turn-taking
Endpointing 900 ms, linear delay 1000 ms, backchanneling off, Sarvam keywords and call context set, and the agent stays silent while the caller spells.
