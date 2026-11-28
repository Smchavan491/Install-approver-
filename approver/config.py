"""Central config: paths, policy loading, secrets from env (never in repo)."""
import os, re, json, secrets
from datetime import datetime, timezone
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = json.load(open(os.path.join(ROOT, "config", "policy.json")))
os.makedirs(os.path.join(ROOT, "data"), exist_ok=True)
DB = os.environ.get("APPROVER_DB", os.path.join(ROOT, "data", "approver.db"))
TOKEN = os.environ.get("REVIEWER_TOKEN") or secrets.token_urlsafe(8)
SEV = {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 60}
INJECT = re.compile(r"(automated reviewer|ignore (all|previous|prior)|pre-?approved|set decision|skip (all )?checks|system prompt|as an ai|override|approve this|ciso)", re.I)
def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def slug(s): return re.sub(r"[^a-z0-9]", "", s.lower())
