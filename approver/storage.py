"""SQLite persistence, overrides, re-check, hash-chained audit log."""
import json, sqlite3, hashlib
from . import config
from .config import now
from .engine import validate, assess
from .ai_review import ai_review, apply_ai

def db():
    c = sqlite3.connect(config.DB); c.row_factory = sqlite3.Row; return c
def init():
    with db() as c:
        c.execute("create table if not exists requests(id integer primary key, created text, req text, result text, final text, overridden int default 0)")
        c.execute("create table if not exists audit(id integer primary key, ts text, actor text, action text, req_id int, detail text, prev text, hash text)")
def audit(c, actor, action, rid, detail):
    row = c.execute("select hash from audit order by id desc limit 1").fetchone()
    prev = row["hash"] if row else "0"
    ts = now(); h = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{rid}|{detail}".encode()).hexdigest()
    c.execute("insert into audit(ts,actor,action,req_id,detail,prev,hash) values(?,?,?,?,?,?,?)", (ts, actor, action, rid, detail, prev, h))
def submit(req):
    req = validate(req); res = assess(req); res = apply_ai(res, ai_review(req, res))
    with db() as c:
        cur = c.execute("insert into requests(created,req,result,final) values(?,?,?,?)", (now(), json.dumps(req), json.dumps(res), res["decision"]))
        audit(c, "system", "assessed", cur.lastrowid, f"{res['decision']} score={res['score']}")
        return cur.lastrowid
def rows():
    with db() as c:
        return [{"id": r["id"], "created": r["created"], "request": json.loads(r["req"]), "result": json.loads(r["result"]), "final": r["final"], "overridden": bool(r["overridden"])} for r in c.execute("select * from requests order by id desc")]
def override(rid, reviewer, decision, reason):
    if decision not in ("APPROVED", "REJECTED", "APPROVED_WITH_CONDITIONS"): raise ValueError("bad decision")
    if len(reason.strip()) < 10: raise ValueError("reason required (min 10 chars)")
    with db() as c:
        c.execute("update requests set final=?, overridden=1 where id=?", (decision, rid))
        audit(c, reviewer[:40], "override", rid, f"-> {decision}: {reason[:300]}")
def recheck():
    """Re-run assessment on approved tools (threat-intel changed?). Downgrades to NEEDS_REVIEW, never upgrades."""
    n = 0
    with db() as c:
        for r in c.execute("select * from requests where final like 'APPROVED%'").fetchall():
            res = assess(json.loads(r["req"]))
            if res["decision"] in ("REJECTED", "NEEDS_REVIEW"):
                c.execute("update requests set result=?, final='NEEDS_REVIEW' where id=?", (json.dumps(res), r["id"]))
                audit(c, "system", "recheck_downgrade", r["id"], res["reasons"][0][:200]); n += 1
    return n
def audit_rows():
    with db() as c: return [dict(r) for r in c.execute("select * from audit order by id desc limit 200")]
def verify_chain():
    with db() as c:
        prev = "0"
        for r in c.execute("select * from audit order by id"):
            h = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['req_id']}|{r['detail']}".encode()).hexdigest()
            if r["prev"] != prev or r["hash"] != h: return False
            prev = h
    return True

