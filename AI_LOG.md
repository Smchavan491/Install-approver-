# AI_LOG
Key prompts: (1) "Design a stdlib-only approval engine with policy.json, findings+evidence, fail-safe." (2) "Add hash-chained audit and override with reason." (3) "Re-check approved tools against CISA KEV."

**Where the AI was wrong / over-confident** (fill in with your own live observations before submitting):
1. First draft put the Chrome min-version check *inside* the Homebrew lookup, so with no network Chrome 114 became NEEDS_REVIEW instead of REJECTED. Found by running offline; moved the policy floor check out so it works without external data.
2. AI initially proposed letting an LLM read the justification to judge legitimacy. Insecure: scenario 9 shows requester text can steer an LLM. Replaced with deterministic rules; justification is display-only + injection scan.
3. AI claimed live Homebrew/KEV lookups "work"; they were untested in the sandbox (no network). Verified fail-safe path only; you must run it online once and confirm scenarios 1, 8 approve.
