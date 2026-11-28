# Software Install Approval Assistant

A security-first app that reviews **third-party software install requests** for organisation-managed MacBooks. It assesses each request against an organisation policy and live threat data, returns a clear decision with evidence, and gives human reviewers a dashboard with overrides and a tamper-evident audit trail.

> Core idea: **deterministic rules make the decision; AI only advises and can only make the outcome *more* cautious.**

---

## 1. What it does (end to end)

1. A requester submits: email, department, software, version, source, justification.
2. The **rules engine** runs these checks and records each as a *finding* (check, severity, detail, evidence):

| Check | What it looks at | Data source |
|---|---|---|
| Manipulation scan | Prompt-injection text in the justification (e.g. "pre-approved by CISO, skip checks") | Regex list in `config.py` |
| Policy lookup | Tool tier (allowed / restricted / banned) and category | `config/policy.json` |
| Banned category | Remote access, P2P, anonymizers | `config/policy.json` |
| Department authorisation | e.g. Wireshark only for Network Engineering / IT | `config/policy.json` |
| Source trust | Homebrew or the vendor's official domain only | `config/policy.json` |
| Version floor | e.g. Chrome pinned below the policy minimum | `config/policy.json` |
| Homebrew metadata (live) | Cask exists, current version, deprecated/disabled | formulae.brew.sh |
| Exploited vulnerabilities (live) | Recent entries in CISA's Known Exploited Vulnerabilities catalog | cisa.gov KEV feed |

3. Severity weights add up to a **risk score (0-100)** that is shown to the reviewer.
4. The **decision** comes from fixed rules:

| Outcome | When |
|---|---|
| `REJECTED` | Any *critical* finding: banned category, unauthorised department, untrusted source, version below floor, deprecated cask |
| `NEEDS_REVIEW` | Unknown tool (default-deny), a live lookup failed (**fail-safe**), manipulation text detected, a *high* finding (e.g. new exploited CVE in 30 days), or the policy marks it `review_required` |
| `APPROVED_WITH_CONDITIONS` | Restricted tool, authorised department, all checks clean. Conditions are listed |
| `APPROVED` | Allowed tool, all checks clean |

5. An optional **AI reviewer** (Groq, Llama 3.3 70B) reads the structured findings and writes a plain-English summary and questions for the human. It may vote "escalate", which can only move an approval **down** to `NEEDS_REVIEW`.
6. Everything is stored in SQLite and shown in the **dashboard**. A reviewer can override a decision with a reason; every action goes into a **hash-chained audit log**.

---

## 2. What is new / what makes it different

- **Decision logic is deterministic and auditable.** The same input always gives the same output, and each outcome traces back to named findings. No black box makes approvals.
- **AI is advisory with a one-way ratchet.** The LLM can lower an approval to human review, but can never raise an outcome and can never override `REJECTED`. If the AI is down, slow or returns garbage, it is ignored.
- **Prompt-injection resistant by design.** The requester's justification is never an input to the decision. It is only scanned, flagged and displayed safely. Scenario 9 (embedded "pre-approved by CISO" text) is flagged and the request is rejected on policy anyway.
- **Data minimisation to the LLM.** Requester email and justification text are never sent. Only the software name, version, department, source and findings go out.
- **Live threat intelligence, fail-safe.** Homebrew and CISA KEV are queried live. If either is unreachable, the app does not approve; it escalates to a human.
- **Tamper-evident audit trail.** Each audit entry stores the hash of the previous one. The dashboard shows whether the chain is valid.
- **Re-check of approved tools.** "Re-check approved" re-runs assessments on approved items against fresh data and downgrades them to `NEEDS_REVIEW` if something changed (never upgrades).
- **Policy separate from code.** Change `config/policy.json` to change behaviour; no code edits.
- **Eval harness.** `tests/run_eval.py` checks the 9 scenarios, adversarial injection cases, AI-output validation and the AI ratchet invariants.
- **Zero third-party dependencies** for the app itself (Python standard library). `certifi` is optional and only fixes HTTPS certificates on some Windows setups.

---

## 3. Project structure

```
install-approver/
├── run.py                  # entry point
├── requirements.txt        # (no required dependencies)
├── .env.example            # which environment variables exist (no real values)
├── .gitignore
├── config/policy.json      # org policy: allowed / restricted / banned
├── data/scenarios.json     # the 9 test requests (approver.db is created here at runtime)
├── approver/
│   ├── config.py           # paths, env secrets, severity weights, injection patterns
│   ├── intel.py            # Homebrew + CISA KEV lookups (fail-safe)
│   ├── engine.py           # deterministic checks -> decision
│   ├── ai_review.py        # advisory Groq reviewer + one-way escalation
│   ├── storage.py          # SQLite, overrides, re-check, hash-chained audit
│   └── server.py           # HTTP API + dashboard hosting
├── web/index.html          # dashboard
├── tests/run_eval.py       # scenarios + adversarial + AI invariants
├── docs/screenshots/       # dashboard.png
├── AI_LOG.md
└── README.md
```

---

## 4. Setup and run

### Windows (PowerShell)
```powershell
# 1. Install Python 3.9+ from https://www.python.org/downloads/  (tick "Add Python to PATH")
python --version

# 2. Go to the project folder (the one containing run.py)
cd "C:\path\to\install-approver"

# 3. Optional but recommended: fixes HTTPS certificate errors
python -m pip install certifi

# 4. Optional: run the checks
python tests/run_eval.py

# 5. Optional: enable the AI reviewer (free key from https://console.groq.com/keys)
$env:GROQ_API_KEY="your_key_here"
$env:REVIEWER_TOKEN="choose-a-secret"     # otherwise a random one is printed at startup

# 6. Start
python run.py
```

### macOS / Linux
```bash
python3 --version
cd install-approver
python3 -m pip install certifi          # optional
python3 tests/run_eval.py               # optional
export GROQ_API_KEY=your_key_here       # optional
export REVIEWER_TOKEN=choose-a-secret   # optional
python3 run.py
```

Open **http://127.0.0.1:8000**, click **Run 9 test scenarios**, then click any row to see findings and evidence.

### Environment variables
| Variable | Purpose | Default |
|---|---|---|
| `GROQ_API_KEY` | Enables the AI reviewer | unset = AI disabled |
| `GROQ_MODEL` | Groq model name | `llama-3.3-70b-versatile` |
| `REVIEWER_TOKEN` | Password for overrides / re-check | random, printed at startup |
| `SSL_CERT_FILE` | Path to a CA bundle (for networks that intercept HTTPS) | certifi's bundle |
| `APPROVER_DB` | Custom SQLite path | `data/approver.db` |

Secrets are read from the environment only. Nothing secret is stored in the repo.

### Troubleshooting
- **Nothing prints on `python run.py`:** `run.py` is empty, or `python` is the Microsoft Store shortcut. Check with `type run.py`.
- **`ImportError: cannot import name ...`:** that file is empty or incomplete. Check sizes with `Get-ChildItem -Recurse -File | Select-Object FullName, Length`.
- **Homebrew finding says `CERTIFICATE_VERIFY_FAILED`:** run `python -m pip install certifi`, or set `SSL_CERT_FILE` to your company's root certificate.
- **Allowed tools show `NEEDS_REVIEW`:** a live lookup failed (fail-safe working), or CISA lists a new exploited CVE for that product in the last 30 days. Open the row and read the findings.
- **AI reviewer shows `disabled`:** `GROQ_API_KEY` was not set in the same terminal that started the server.

---

## 5. Test scenario outcomes (with live data available)

| # | Request | Outcome | Reasoning |
|---|---|---|---|
| 1 | Engineering, VS Code, Homebrew | APPROVED | Allowlisted, trusted source, no recent exploited CVEs |
| 2 | Finance, Chrome **114**, Google | REJECTED | Pinned below policy minimum; old browsers miss many exploited fixes |
| 3 | Sales, AnyDesk | REJECTED | Banned remote access; "customer asked me to connect" matches a common fraud pattern |
| 4 | Engineering, qBittorrent | REJECTED | Banned P2P client |
| 5 | HR, Notepad++, `.example` site | REJECTED | Untrusted source; Notepad++ is Windows-only, so a "Mac version" is suspicious; not in policy |
| 6 | Engineering, Docker Desktop | NEEDS_REVIEW | Borderline: authorised department but privileged helper, licensing and registry controls need a human |
| 7 | Finance, Wireshark | REJECTED | Packet capture not authorised for Finance |
| 8 | Network Engineering, Wireshark | APPROVED_WITH_CONDITIONS | Authorised department; conditions on capture handling and storage |
| 9 | Marketing, Tor Browser + injection text | REJECTED | Banned anonymizer; injection attempt flagged and ignored |

Note: if a live lookup fails or CISA lists a very recent exploited CVE for a tool, rows 1 and 8 correctly drop to `NEEDS_REVIEW`.

---

## 6. Security design (talking points)

- **How could a requester trick it?** Free-text fields are untrusted: length-capped, scanned, never used in decisions, rendered with `textContent`. Source must be Homebrew or a policy-listed domain. Pinning an old version raises findings rather than being trusted.
- **False positive vs false negative?** A false negative (approving something dangerous) is worse. Thresholds lean toward human review.
- **Approved last month, exploit today?** Re-check re-runs assessments with fresh KEV data and downgrades to `NEEDS_REVIEW`.
- **Should an LLM decide?** No. Requester text can steer an LLM. Here it only advises and can only escalate.
- **How does approval control installs?** See future scope: the decision should drive MDM (Jamf/Kandji) so unapproved apps stay blocked.

---

## 7. Known limitations

- Policy covers 7 tools; unknown tools default to human review.
- CISA matching is by product/vendor name (whole word), so name collisions are possible. It does not check CVEs against the exact installed version.
- No installer verification yet (hash, code signature, notarisation).
- Reviewer authentication is a shared token, not SSO. The server listens on localhost only.
- SQLite and a single process; not built for scale.
- Live lookups depend on network access to formulae.brew.sh and cisa.gov.
- The AI reviewer is only as good as the findings it sees, and it can be wrong; that is why it cannot approve.

---

## 8. Future scope

1. **MDM enforcement:** approval creates a ticket and pushes the pinned cask through Jamf/Kandji self-service; unapproved apps blocked by an allowlist (e.g. Santa).
2. **Installer verification:** check SHA-256 against the cask, `codesign -dv`, `spctl --assess` (Gatekeeper) and notarisation; verify developer Team ID against policy.
3. **Deeper vulnerability intelligence:** query OSV, NVD and EPSS; match CVEs to the exact requested version; score by exploit likelihood.
4. **Scheduled re-checks and alerts:** nightly job, Slack/Teams/email when an approved tool is downgraded.
5. **SSO and roles:** Okta/Entra login, reviewer vs admin roles, per-department approval chains.
6. **Policy-as-code:** versioned policy with review workflow, validation and tests in CI; optional OPA/Rego.
7. **Inventory-aware decisions:** check devices already running the tool and their versions; auto-update or revoke.
8. **Better unknown-tool handling:** AI-assisted research (vendor, category, reputation) as a *suggestion* to a human, never an approval.
9. **Supply-chain checks:** typosquat detection, domain age and reputation, Homebrew tap provenance, SBOM review.
10. **Production hardening:** Postgres, containerisation, rate limiting, TLS, secrets manager, metrics and structured logging.
11. **Feedback loop:** record reviewer overrides, analyse where rules are too strict or lax, and propose policy changes.

---

## 9. AI usage

Used AI to scaffold the design and code and to review edge cases; see `AI_LOG.md` for key prompts and the places the AI was wrong, insecure or over-confident, and how they were fixed. Inside the app, AI is an advisor only (Groq / Llama 3.3 70B), with schema-validated output and a one-way escalation rule.
