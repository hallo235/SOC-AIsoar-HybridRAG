# AGENTS.md — pointer for non-Claude agents (Codex, Gemini, Cursor, Antigravity)

**Project:** SOC-AIsoar-HybridRAG

The canonical agent contract is [CLAUDE.md](CLAUDE.md). Read it first, then [docs/STATE.md](docs/STATE.md),
[docs/TASKS.md](docs/TASKS.md) and [docs/HANDOFF.md](docs/HANDOFF.md). This file only keeps the section anchors that
source code and tests cite (`AGENTS.md §2.x`). The full previous version (v2.2.0, 2026-11-25) is archived locally at
`docs/archive/AGENTS_v2.2.0.md` (untracked: it names infrastructure hosts and must not be committed).

## 2. Absolute constraints (anchors kept for code references)
- **§2.1 Gemini exclusivity** — Google Gemini is the only LLM provider; model IDs live only in `soar/gemini_models.py`;
  no OpenAI/GPT fallback; on 429/503 degrade to `AI_DEGRADED` deterministic triage. → [CLAUDE.md §3](CLAUDE.md),
  [docs/decisions/ADR.md](docs/decisions/ADR.md) ADR-06.
- **§2.2 Backend is authoritative** — authorization, Four-Eyes and the `executed: false` invariant are enforced in
  Python and PostgreSQL (`ck_soar_approvals_four_eyes`), never only in the UI. → [docs/security/SECURITY.md](docs/security/SECURITY.md).
- **§2.3 Data provenance** — five tiers (`REAL_OPERATIONAL_TELEMETRY`, `AUTHORITATIVE_PUBLIC_KNOWLEDGE`,
  `PUBLIC_DEMONSTRATION_DATASET`, `SYNTHETIC_TEST_FIXTURE`, `UNKNOWN_PROVENANCE`); synthetic data is never labelled live.
  → [docs/security/SECURITY.md](docs/security/SECURITY.md).
- **§2.4 Git and environment safety** — no `reset --hard` / `clean -fd` / blind deletion; never touch production or the
  partner's lab; use local replay data. → [CLAUDE.md §3](CLAUDE.md).
