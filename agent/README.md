# Raksha — Scam SOS agent

| Version | Bolna agent ID | Status |
|---|---|---|
| V0 | `ca884fa6-4f1e-4270-9038-70ce7c2fcbcb` | Created 19 Dec, basic call bot (prompt + Hinglish voice + turn-taking) |
| V1→V2 | `561bbc92-3583-43d4-986c-b79aa9df25a8` | Graph agent. V2 (current): listen → analyze_story (NER + counter-questions) → investigate → verdict → report. See `docs/v2-listener.md` |

- `v0_system_prompt.md`: the system prompt (source of truth, copy changes to Bolna)
- `v0_agent_config.json`: the `agent_config` sent to `create_agent`

## Stack
- STT: Sarvam `saaras:v4`, `hi`, endpointing 400 ms
- LLM: OpenAI `gpt-5.4-mini`, max 150 tokens
- TTS: Sarvam `bulbul:v4-flash`, voice `ishita_enhi_customer` (code-mixed)
- Turn-taking: interrupt after 3 words, backchanneling on, 20 s silence hangup, 300 s max call
