"""External threat/inventory data sources (fail-safe: return errors, never raise)."""
import json, re, time, urllib.request
_cache = {}

def fetch_json(url, ttl=3600):
    """External lookup. Returns (data, error). Never raises -> caller fails safe."""
    c = _cache.get(url)
    if c and time.time() - c[0] < ttl: return c[1], None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "install-approver"}), timeout=8) as r:
            d = json.load(r); _cache[url] = (time.time(), d); return d, None
    except Exception as e:
        return None, str(e)[:120]

def major(v):
    m = re.match(r"\d+", str(v)); return int(m.group()) if m else None

