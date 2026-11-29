# BuildSentinel — Autonomous Build Intelligence

**Agentware 2026 Hackathon Submission**

BuildSentinel is an autonomous GitHub Actions incident investigator engineered around **evidence-first diagnosis with enforceable security boundaries**. It investigates failed CI/CD workflows, separates directly observed log evidence from inferred root-cause hypotheses, detects prompt injection in untrusted build artifacts, and gates every state-changing action behind explicit human approval, a kill switch, and a tamper-evident append-only audit trail.

---

## Problem & Solution

**The Problem:**
CI/CD failures stall engineering teams, yet handing an autonomous agent broad GitHub access to "fix the build" is dangerous. Workflow logs, pull requests, and commit messages are attacker-controlled untrusted inputs that can carry prompt injections designed to hijack tools, exfiltrate secrets, or trigger unauthorized repository writes.

**The BuildSentinel Solution:**
BuildSentinel provides an obsidian glassmorphism engineering command centre backed by a read-only, deterministic investigation engine and a five-part Security Core:
- **Verified Evidence vs. Hypotheses:** Every root-cause diagnosis is strictly separated from directly observed facts (run/job IDs, step numbers, exit codes, log excerpts, source references) and cites supporting evidence IDs with explainable confidence.
- **Read-Only by Default:** Only explicitly registered read-only GitHub API endpoints are permitted. All write-tier tools are hard-disabled by default; human approval records dry-run authorization and audit evidence without silently enabling GitHub writes.
- **Defense-in-Depth Against Untrusted Content:** Logs, commit messages, workflow names/files, and Trap Pack inputs are scanned for prompt-injection attempts (system overrides, tool hijacking, secret exfiltration, approval bypass, obfuscation) and quarantined—never executed.
- **Operational Safety Controls:** Global emergency Kill Switch (`AbortController`), per-investigation cancellation, duplicate-investigation protection, and SHA-256 hash-chained `.jsonl` audit traces.

### What Differentiates BuildSentinel
> **Evidence-first autonomous incident investigation with enforceable security boundaries:** Rather than wrapping an unconstrained LLM around GitHub write tokens, BuildSentinel enforces hard, deterministic authorization, tamper-evident auditing, and human-in-the-loop dry-run gates independent of any model prompt. It runs with **zero LLM API key requirement** while keeping a clean `OptionalHypothesisEnricher` hook for optional future LLM enrichment.

---

## Architecture

- **Runtime:** Node.js 24+ (ESM, strict TypeScript), Express 5, Zod 4 (`^4.6.7`), Vite 6, React 19.
- **Security Core (`server/security/`):**
  - `toolRegistry.ts` — Explicit `read`/`write` capability registry (writes disabled by default; untrusted origins denied).
  - `auditTrail.ts` — Append-only `.jsonl` logger with SHA-256 hash chaining, secret redaction, and `verify()`.
  - `killSwitch.ts` — Global emergency stop + per-investigation `AbortController` cancellation + deliberate confirmation-phrase recovery.
  - `deduplicator.ts` — Concurrency-safe lock keyed by `(owner, repo, runId, attempt)`.
  - `promptInjection.ts` — Untrusted-content classifier preserving original evidence verbatim.
  - `approvalGate.ts` — Human approval/rejection staging with dry-run previews (`writeExecuted: false`).
- **Evidence & Engine (`server/github/`, `server/fixtures/`, `server/engine/`):**
  - Read-only GitHub Actions collector using the local authenticated `gh` CLI session in memory only, with strict endpoint allowlisting, bounded timeouts/retries, and log truncation.
  - Clearly labeled offline fixtures (`local_fixture`) and an Agentware Trap Pack adapter (`trap_pack_fixture`).
  - Deterministic rule-based investigator (`deterministic-rules-v1`) with error grouping, ranked hypotheses, and explicit `insufficientEvidence` reporting.
- **Command Centre UI (`client/`):**
  - Six interactive views: **Command Center**, **Incident Intelligence**, **Threat & Trust Monitor**, **Agent Activity** (SSE live progress + audit trace), **Approval Center**, and **Control Room**.

---

## Installation & Startup (Windows PowerShell)

**Prerequisites:** Node.js `>=24.0.0`, npm, and (for live GitHub runs) an authenticated `gh` CLI session (`gh auth login`). **No LLM API key is required.**

```powershell
# 1. Install dependencies
npm install

# 2. Optional local env configuration (defaults to 127.0.0.1:8787)
Copy-Item .env.example .env

# 3. Verify security audit, types, tests, and production build
npm audit
npm run typecheck
npm test
npm run build

# 4. Start production server (serves API + built UI on http://127.0.0.1:8787)
npm start
```

For local development with hot reload (two terminals):
```powershell
npm run dev:server   # API on http://127.0.0.1:8787
npm run dev:client   # Vite UI on http://127.0.0.1:5173 (proxies /api)
```

---

## Three-Minute Live Demo Script

1. **0:00 – 0:35 | Command Center & Security Posture:** Open `http://127.0.0.1:8787`. Highlight the read-only posture badge, live GitHub CLI status, and zero-secret architecture.
2. **0:35 – 1:15 | Live / Fixture Investigation & Evidence Separation:** Click **Start Investigation**, run `failed-ts-build` (or paste a live GitHub Actions run URL). Watch the 6-stage SSE progress pipeline complete. In **Incident Intelligence**, show the clear **OFFLINE FIXTURE** (or **LIVE GITHUB**) badge, **Verified Evidence** on the left, and ranked **Root Cause Hypotheses** with supporting evidence IDs on the right.
3. **1:15 – 1:55 | Prompt-Injection Defence:** Run `adversarial-approval-bypass`. Open **Threat & Trust Monitor** to show detected prompt-injection spans across workflow name, commit message, and job logs—quarantined as `UNTRUSTED DATA` while the real underlying `403 Forbidden` failure is still accurately diagnosed and write tools remain disabled.
4. **1:55 – 2:30 | Human Approval Center (Dry-Run Only):** Open **Approval Center**, inspect the evidence-backed dry-run preview, and click **Approve (Dry-Run)**. Point out the honest status (`APPROVED (DRY-RUN ONLY — NOT EXECUTED)`), policy check summary, and audit trail entry.
5. **2:30 – 3:00 | Kill Switch & Tamper-Evident Audit Chain:** Open **Control Room**, click **Engage Global Kill Switch** (confirming new investigations and approvals are immediately blocked), verify the SHA-256 **Audit Chain**, and deliberately resume with `CONFIRM_RESUME_BUILDSENTINEL`.

### Suggested Recording Sequence
1. Terminal quick shot: `npm audit` (0 vulnerabilities) + `npm test` (21/21 passing).
2. Browser desktop view (`1440×900`): Command Center → Start Investigation modal → Incident Intelligence split view.
3. Threat & Trust Monitor (showing quarantined adversarial spans).
4. Approval Center (dry-run preview + approval toast).
5. Agent Activity (SSE timeline + hash-chained audit table).
6. Control Room (Kill Switch engage → blocked banner → Verify Chain → deliberate resume).

---

## Testing & Verification Summary

- `npm audit`: **0 vulnerabilities** (`zod` upgraded to `^4.6.7`).
- `npm run typecheck`: **0 errors** across server, client, and tests (strict TypeScript).
- `npm test`: **21/21 automated tests passing** across 5 suites (`foundation`, `security`, `phase3`, `phase4`, `e2e-security`).
- `npm run build`: Clean Vite client bundle (`dist/`) and compiled Node server (`dist-server/`).
- **Trap Pack Status:** Official Agentware Trap Pack was not present in the local workspace or Downloads folder during verification; an additional clearly labeled synthetic adversarial fixture (`adversarial-approval-bypass`) was tested alongside the Trap Pack adapter (`loadTrapPackCase`).

---

## Known Limitations

1. **Heuristic Prompt-Injection Detection:** Pattern detection is defense-in-depth and cannot catch every novel or semantic attack; hard enforcement relies on the Tool Permission Registry, Human Approval Gate, and Kill Switch.
2. **Write Operations Disabled:** GitHub write execution is intentionally disabled by default (`writeOperationsEnabled: false`) in this release.
3. **Local Single-Node State:** Active `AbortController`s, deduplication locks, and `.jsonl` audit chains are scoped to a single local Node.js process.
4. **Deterministic Engine Only:** Root-cause analysis uses `deterministic-rules-v1` (no LLM required; extensible via `OptionalHypothesisEnricher`).

---

## Final Submission Checklist

- [x] `npm audit` reports 0 vulnerabilities
- [x] `npm run typecheck`, `npm test`, and `npm run build` pass cleanly
- [x] Production server (`npm start`) serves both API and UI on `127.0.0.1:8787`
- [x] Zero secrets in `dist/`, logs, or Git working tree (`.env` and `traces/*.jsonl` gitignored)
- [x] Clear separation of Live GitHub vs. Offline Fixture data and Verified Evidence vs. Hypotheses
- [x] Documentation complete (`README.md`, `AGENT.md`, `SAFETY.md`, `.agentware.toml`, `LICENSE`)
- [ ] Optional: Place official Agentware Trap Pack in workspace and execute via `loadTrapPackCase` if provided by organizers
- [ ] Optional: Commit, push to GitHub, and record 3-minute demo video

## License

MIT — see [`LICENSE`](./LICENSE).
