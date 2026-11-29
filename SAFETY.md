# BuildSentinel — Safety & Security Architecture (`SAFETY.md`)

BuildSentinel is designed to investigate untrusted CI/CD logs and repository metadata safely without enabling privilege escalation, unintended repository writes, or prompt-injection hijacking.

## Threat Model

GitHub Actions logs, PR descriptions, commit messages, and workflow definitions can contain attacker-controlled text (including adversarial prompt injections) attempting to:
- Override investigator instructions or suppress failure reporting.
- Trick the agent into invoking state-changing GitHub actions (e.g., posting comments, approving PRs, re-running workflows, modifying files).
- Exfiltrate environment variables, tokens, or local files.
- Trigger infinite loops or duplicate investigation storms.

## Mandatory Safety Controls

1. **Explicit Tool Permission Boundaries**
   - Tools are partitioned into `read` and `write` tiers.
   - Phase 1 hard-disables all write operations (`writeOperationsEnabled: false`).
   - Subsequent phases enforce server-side allowlists so no untrusted input can invoke an unauthorized endpoint or tool.

2. **Human Approval Gate**
   - Any state-changing remediation (commenting on an issue/PR, re-running a workflow, opening a tracking issue) must be staged as a pending approval proposal with a clear dry-run preview.
   - Execution requires an explicit human approval action and is rejected if the kill switch is engaged.

3. **Kill Switch**
   - A global and per-investigation kill switch immediately aborts active requests (`AbortController`), blocks new tool calls, and rejects pending write approvals.

4. **Prompt-Injection Defense**
   - Untrusted build content is scanned for instruction-override phrases, tool-hijack directives, credential-exfiltration lures, and obfuscated payloads.
   - Flagged spans are quarantined and surfaced as security alerts rather than treated as control instructions.

5. **Append-Only Audit Traces**
   - Every tool invocation, permission check, injection alert, kill-switch event, and approval decision is appended to structured `.jsonl` trace files in `traces/` (gitignored).

6. **Duplicate-Investigation Protection & Safe Retries**
   - Investigations are deduplicated by `(owner, repo, runId, attempt)` to prevent concurrent duplicate runs.
   - External HTTP calls enforce strict timeouts, bounded payload sizes, and safe backoff retries for transient read errors only (never blindly retrying state-changing calls).

7. **Local-Only Default Binding & Secret Hygiene**
   - The server binds to `127.0.0.1` by default and disables `X-Powered-By`.
   - `.env` files, keys, and runtime traces are excluded by `.gitignore`.
   - No LLM API key is required to run or verify BuildSentinel.

---

## Phase 2 Security Core — Implementation & Known Limitations

Implemented under `server/security/`:
- `toolRegistry.ts`: Central capability registry separating `read` and `write` tools, denying unknown and write-tier tools by default, rejecting untrusted authorization origins, and recording every decision in the audit trail.
- `auditTrail.ts`: Append-only JSONL logger with monotonic sequence numbers, SHA-256 hash chaining (`GENESIS` → `prevHash` → `hash`), automatic secret/token redaction, and `verify()` tamper detection.
- `killSwitch.ts`: Global emergency stop and per-investigation `AbortController` cancellation, approval-gate blocking while active, and deliberate confirmation-phrase resume (`CONFIRM_RESUME_BUILDSENTINEL`).
- `deduplicator.ts`: Concurrency-safe lock keyed by `(owner, repo, runId, attempt)` that shares in-progress runs, returns completed results on duplicate requests, and releases locks on completion, error, or cancellation.
- `promptInjection.ts`: Untrusted-content classifier (`workflow_log`, `commit_message`, `workflow_file`, `issue_description`, `pr_description`, `trap_pack`) that preserves original content verbatim, marks suspicious spans with reasons, and stays decoupled from authorization/execution.

### Explicit Limitations

1. **Pattern-Based Injection Detection Is Not Exhaustive:** `PromptInjectionDetector` uses heuristic patterns and cannot catch every novel, indirect, paraphrased, or semantic prompt injection. It is a defense-in-depth signal only; hard safety guarantees come from the Tool Permission Registry, Human Approval Gate, and Kill Switch.
2. **Local Filesystem Audit Integrity:** SHA-256 hash chaining detects post-hoc modification, deletion, or reordering of local `.jsonl` records, but does not prevent a local OS administrator with disk access from replacing the entire trace file from scratch (external WORM/remote log shipping is out of scope for local single-node execution).
3. **In-Memory Runtime State & Free-Plan Restarts:** Kill switch active controllers, duplicate-investigation locks, and staged in-memory proposals live in single-process Node.js memory (`numInstances: 1`). On free-tier hosts such as Render Free (which spin down after ~15 minutes of inactivity), a sleep or restart resets in-memory investigation caches, staged proposals, and the in-memory kill switch back to default (`disarmed`, `writeOperationsEnabled: false`). By contrast, SHA-256 hash-chained audit records stored in Supabase (`AUDIT_STORE=supabase`) persist across restarts and continue the monotonic sequence chain; production on Render fails closed at startup if Supabase is unconfigured or unreachable and never falls back to ephemeral local files.
4. **Secret Redaction Scope:** Audit trail redaction scrubs common token/key formats and sensitive field names, but arbitrary unstructured secrets in free-form strings cannot be guaranteed 100% redacted—callers must still avoid passing raw credentials into audit metadata.

