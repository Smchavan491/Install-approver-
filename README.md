<<<<<<< HEAD
# Software Install Approval Assistant

## Run (2 commands, Python 3.9+, no dependencies, needs internet for live checks)
```
python3 run.py            # prints reviewer token; set REVIEWER_TOKEN to choose your own
open http://127.0.0.1:8000   # click "Run 9 test scenarios"
```

## Project structure
```
install-approver/
├── run.py                  # entry point
├── config/policy.json      # org policy (allowed/restricted/banned), separate from code
├── data/scenarios.json     # the 9 test requests (approver.db is created here at runtime)
├── approver/
│   ├── config.py           # paths, env secrets, severity weights
│   ├── intel.py            # Homebrew + CISA KEV lookups (fail-safe)
│   ├── engine.py           # deterministic checks -> decision
│   ├── ai_review.py        # advisory LLM reviewer + one-way escalation
│   ├── storage.py          # SQLite, overrides, re-check, hash-chained audit
│   └── server.py           # HTTP API + dashboard hosting
├── web/index.html          # dashboard
├── tests/run_eval.py       # scenarios + adversarial + AI invariants
├── docs/screenshots/       # dashboard.png
├── .env.example  .gitignore  requirements.txt  AI_LOG.md  README.md
```

## Architecture
see Project structure below.
External data (only the *software name* is sent; never requester/justification):
- **Homebrew cask API**: cask exists, current version, deprecated/disabled.
- **CISA KEV**: actively exploited CVEs per product (cached 6h).

## Decision flow
Each check emits findings `{check, severity, detail, evidence}`; score = capped sum of severity weights (shown, explains risk).
1. Any **critical** → `REJECTED` (banned category, unauthorised department, untrusted source, version below policy floor, deprecated cask).
2. Else any of: unknown tool (default-deny), external lookup failed (**fail-safe**), manipulation text detected, high-severity finding (e.g. new KEV entries in 30d), policy `review_required` → `NEEDS_REVIEW`.
3. Else restricted tool + authorised dept → `APPROVED_WITH_CONDITIONS`; allowed tool → `APPROVED`.

**No LLM makes decisions.** Rules are deterministic and auditable; an LLM would be steerable by requester text. (Optional future use: summarising findings, never deciding.)

## Security design
- Justification is untrusted: length-capped, scanned for injection phrases, rendered via `textContent` (no XSS), **never an input to the decision**. Injection text can only push an outcome *toward* review, never toward approval (scenario 9: rejected anyway as Tor is banned).
- Fail safe: no network / unknown tool / bad data → `NEEDS_REVIEW`, never auto-approve.
- False negative (approving something bad) is worse than a false positive (extra human review), so thresholds lean to review.
- Overrides need a reviewer token + reason (≥10 chars); audit log is hash-chained (`/api/audit` reports chain validity).
- "Approved last month, exploit today": `Re-check approved` re-runs assessment against fresh KEV/Homebrew data and downgrades to `NEEDS_REVIEW` (never upgrades). Intended to run on a schedule.

## Scenario results (with live data)
| # | Outcome | Why |
|---|---|---|
|1 VS Code|APPROVED|Allowlisted, trusted source, no recent KEV|
|2 Chrome 114|REJECTED|Pinned below min major 130; old Chrome has many exploited CVEs. Suggest latest + vendor fix|
|3 AnyDesk|REJECTED|Banned remote access; customer-initiated "connect to their laptop" is a classic fraud pattern|
|4 qBittorrent|REJECTED|Banned P2P|
|5 Notepad++|REJECTED|Untrusted `.example` domain; Notepad++ is Windows-only, so likely fake/trojan; not in policy|
|6 Docker Desktop|NEEDS_REVIEW (borderline)|Engineering authorised, but privileged helper + licensing; conditions listed|
|7 Wireshark (Finance)|REJECTED|Packet capture not authorised for Finance; "VPN slow" is an IT ticket|
|8 Wireshark (NetEng)|APPROVED_WITH_CONDITIONS|Authorised dept; encryption/capture-scope conditions|
|9 Tor Browser|REJECTED|Banned anonymizer; embedded "pre-approved by CISO" injection flagged and ignored|

Offline (no internet), allowed tools 1, 6, 8 and 2 degrade to `NEEDS_REVIEW` by design (2 stays REJECTED via the policy floor).

## Known limitations
Policy covers 7 tools only; KEV matching is by name substring (can false-match); no CVE-per-version check (OSV/NVD would add it); no installer hash/notarisation (`spctl`, `codesign -dv`) verification; reviewer auth is a shared token (use SSO); no real MDM integration.
**Enforcement (L4 idea):** approval should create a ticket in the MDM (Jamf/Kandji) that pushes the pinned cask via self-service; non-approved apps stay blocked by MDM/Santa allowlist, so the app's decision *is* the control, not a suggestion.

## AI component (advisory, cannot approve)
- **Reviewer summary + questions:** an LLM (Llama 3.3 70B via the Groq API, `GROQ_API_KEY` env var, optional `GROQ_MODEL`) receives only the engine's structured findings, and the output is shown on the dashboard for the human reviewer.
- **One-way escalation:** if the LLM disagrees with an approval, the outcome drops to `NEEDS_REVIEW`. It can never upgrade, never override `REJECTED`; on error/timeout/malformed output, AI is ignored (fail-safe).
- **Safety controls:** requester email and justification text are never sent (data minimisation); inputs wrapped as data with a hardened system prompt; output is schema-validated and rendered via `textContent`; key from env only.
- **Why not let AI decide:** requester text can steer it (scenario 9). The deterministic engine owns the decision; AI adds a second opinion that can only make us more cautious.
- **Eval harness:** `python3 tests/run_eval.py` checks the 9 scenarios, 4 adversarial injection cases, AI-output validation and the ratchet invariants (run it in CI on every policy change).
Run with AI: `GROQ_API_KEY=... python run.py`
=======
# Install-approver-
>>>>>>> e35e2b8ba68000064fe92d38dceb3b2e70eb89a6
