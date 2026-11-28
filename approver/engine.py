"""Deterministic assessment engine: findings -> decision. No LLM here."""
import re, urllib.parse
from datetime import datetime, timedelta
from .config import POLICY, SEV, INJECT, slug
from .intel import fetch_json, major

def validate(req):
    out = {}
    for k, mx in [("requester", 80), ("department", 40), ("software", 80), ("version", 30), ("source", 120), ("justification", 500)]:
        v = req.get(k, "")
        if not isinstance(v, str) or not v.strip(): raise ValueError(f"missing field: {k}")
        out[k] = v.strip()[:mx]
    return out

def assess(req):
    F = []
    def add(check, sev, detail, evidence=""): F.append({"check": check, "severity": sev, "detail": detail, "evidence": evidence})
    pol = POLICY["tools"].get(slug(req["software"]))
    unavailable = False
    # 1. Prompt-injection / manipulation scan. Justification is NEVER used for decisions, only displayed + scanned.
    inj = INJECT.search(req["justification"])
    if inj: add("manipulation", "high", "Justification contains text attempting to influence the reviewer. Ignored; flagged for human.", f"matched: '{inj.group(0)}'")
    # 2. Policy lookup
    if not pol:
        add("policy", "medium", "Software not in organisation policy (default-deny -> human review).", "")
    else:
        add("policy", "info", f"Policy tier: {pol['tier']} / category: {pol['category']}", "policy.json")
        cat = pol["category"]
        if cat in POLICY["banned_categories"]:
            add("banned_category", "critical", f"Category '{cat}' is banned: {POLICY['banned_categories'][cat]}", "policy.json")
        if pol.get("alternative"): add("alternative", "info", pol["alternative"])
        ad = pol.get("allowed_departments")
        if ad and req["department"] not in ad:
            add("department", "critical", f"{req['department']} is not an authorised department for this tool (allowed: {', '.join(ad)}).", "policy.json")
        elif ad: add("department", "info", f"{req['department']} is authorised.")
    # 3. Source check
    src = req["source"].lower()
    doms = (pol or {}).get("official_domains", [])
    if src == "homebrew":
        pass
    elif any(src == d or src.endswith("." + d) for d in doms):
        add("source", "info", f"Source '{src}' is a known official domain.", "policy.json")
    else:
        add("source", "critical", f"Source '{src}' is not Homebrew or a known official domain: possible trojanised/typosquat installer.", "policy.json")
    # 3b. Policy version floor (offline-capable, no external data needed)
    if pol and pol.get("min_major") and req["version"].lower() != "latest":
        mj = major(req["version"])
        if mj is not None and mj < pol["min_major"]:
            add("version", "critical", f"Pinned version {mj} is below policy minimum {pol['min_major']}. Old browsers are missing many exploited fixes.", "policy.json")
    # 4. Homebrew cask metadata (live)
    if pol:
        cask = pol["cask"]
        d, err = fetch_json(f"https://formulae.brew.sh/api/cask/{urllib.parse.quote(cask)}.json")
        if err:
            unavailable = True; add("homebrew", "medium", "Could not reach Homebrew API; cannot verify. Failing safe.", err)
        else:
            cur = d.get("version", "?")
            add("homebrew", "info", f"Cask '{cask}' exists; current version {cur}; homepage {d.get('homepage')}", f"https://formulae.brew.sh/api/cask/{cask}.json")
            if d.get("deprecated") or d.get("disabled"):
                add("homebrew", "critical", "Cask is deprecated/disabled upstream.", f"deprecated={d.get('deprecated')} disabled={d.get('disabled')}")
            if req["version"].lower() != "latest":
                mj, cj = major(req["version"]), major(cur)
                if mj is None: add("version", "medium", "Unparseable version.", req["version"])
                else:
                    if cj and cj - mj > POLICY["max_major_versions_behind"]:
                        add("version", "high", f"Pinned {mj} is {cj-mj} majors behind current {cj}.", "Homebrew")
        # 5. CISA KEV (live exploited-vulnerability catalog)
        k, err = fetch_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 6 * 3600)
        if err:
            unavailable = True; add("kev", "medium", "Could not reach CISA KEV; cannot verify. Failing safe.", err)
        else:
            names = [n.lower() for n in pol.get("kev", [])]
            hits = [v for v in k.get("vulnerabilities", []) if any(n in (v["vendorProject"] + " " + v["product"]).lower() for n in names)]
            cutoff = (datetime.now() - timedelta(days=POLICY["recent_kev_days"])).strftime("%Y-%m-%d")
            recent = [v for v in hits if v["dateAdded"] >= cutoff]
            if recent:
                add("kev", "high", f"{len(recent)} actively-exploited CVE(s) added to CISA KEV in last {POLICY['recent_kev_days']} days. Verify the installed version is patched.", ", ".join(v["cveID"] for v in recent[:5]))
            else:
                add("kev", "info", f"{len(hits)} historical KEV entries; none in last {POLICY['recent_kev_days']} days.", "CISA KEV")
            if hits and req["version"].lower() != "latest":
                add("kev", "high", "Pinned (non-latest) version of a product with known exploited vulnerabilities.", ", ".join(v["cveID"] for v in hits[-3:]))
    score = min(100, sum(SEV[f["severity"]] for f in F))
    sevs = {f["severity"] for f in F}
    conditions = (pol or {}).get("conditions", [])
    if "critical" in sevs:
        dec = "REJECTED"
    elif not pol or unavailable or inj or "high" in sevs or (pol or {}).get("review_required"):
        dec = "NEEDS_REVIEW"
    elif pol["tier"] == "restricted":
        dec = "APPROVED_WITH_CONDITIONS"
    else:
        dec = "APPROVED"
    reasons = [f["detail"] for f in F if SEV[f["severity"]] >= 15] or ["All checks passed against policy and live data."]
    return {"decision": dec, "score": score, "findings": F, "reasons": reasons, "conditions": conditions}

