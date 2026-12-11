"""Native acceptance of the public R014 budget variant; no private engine required."""
import argparse
import collections
import fcntl
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from assemble import assemble, sha

RESULT_PIN = "b91155a3f4705d82a647f837578cd0b3e173bb115d83d69408489c76f9904cdd"
ORIGIN_PIN = "be7fbd4cf55c9285eea936cc588bf126df4462882a3890fc5d4aa46623fc9df3"

def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8")).hexdigest()

ROLES=('A','B','TARGET');CAPS=[0,4,12,30,70,100,159]
def require(x,msg):
    if not x:raise ValueError(msg)
def read(p):return json.loads(Path(p).read_text())
def save(p,x):Path(p).write_text(json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
def rows(p,s,args=()):
    with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True)) as c:return c.execute(s,args).fetchall()
def normalize(r):
    o=json.loads(json.dumps(r))
    for row in o:
        v=row['result']['verified_observation'];v.pop('receipt_sha');v['generation'].pop('epoch')
    return o
def counter3(items):return collections.Counter(tuple(x[:3]) for x in items)
def inspect(w,out,name,installation_pin):
    ledger=w/'PRIVATE/P1-BUDGET.sqlite';dbs=[ledger,w/'LOCAL_ROUTER.sqlite'];origins=[];roles={};effects=0;refusals=[]
    charges=rows(ledger,'SELECT role,scope,request_id,request_sha FROM charges ORDER BY seq')
    grants=rows(ledger,'SELECT grant_id,previous_cap,new_cap FROM grants ORDER BY seq');init=rows(ledger,'SELECT cap FROM settings WHERE id=1')[0][0]
    require(rows(ledger,'SELECT run FROM settings WHERE id=1')==[(str(w.resolve()),)],'ledger binding')
    for role in ROLES:
        p=w/f'LIVE_{role}/PHYSICAL.sqlite';dbs.append(p);orig=rows(p,'SELECT scope,id,request_sha FROM origins ORDER BY seq')
        roles[role]=len(orig);origins.extend((role,*x) for x in orig);effects+=rows(p,'SELECT count(*) FROM effects')[0][0]
        for seq,path,status,body in rows(p,'SELECT seq,path,status,reply FROM wire WHERE status<>200 ORDER BY seq'):
            require((path,status,json.loads(body))==('/origin',409,{'error':'P1_PHYSICAL_BUDGET_EXHAUSTED'}),'physical refusal');refusals.append(dict(role=role,wire_seq=seq))
    require(all(rows(p,'PRAGMA integrity_check')==[('ok',)] for p in dbs),'database integrity')
    require(collections.Counter(charges)==collections.Counter(origins) and len(counter3(origins))==len(origins),'one-to-one charges')
    require(canonical_digest(sorted([list(x[:3]) for x in origins]))==ORIGIN_PIN and roles==dict(A=51,B=51,TARGET=57),'R002 operation identity regression')
    public=rows(w/'LOCAL_ROUTER.sqlite','SELECT response FROM requests ORDER BY seq');saved=[json.loads(r[0]) for r in public if r[0] is not None]
    require(len(public)==len(saved)==9 and saved==read(w/'results.json') and canonical_digest(normalize(saved))==RESULT_PIN and effects==4,'result/effect regression')
    if name=='reopen':
        require(init==0 and grants==[(f'stage-{b}',a,b) for a,b in zip(CAPS,CAPS[1:])],'grant sequence')
        segments=[read(w/f'SEGMENT-{i:03d}.json') for i in range(1,8)];seal=read(w/'RESTART-SEAL.json')
        actual={p.relative_to(w).as_posix():sha(p) for p in w.rglob('*') if p.is_file() and p.relative_to(w).as_posix() not in ('RESTART-SEAL.json','RESTART.lock')}
        require(seal['files']==actual and all(seal[k]==v for k,v in segments[-1].items()),'final seal readback')
        require([s['meter']['cap'] for s in segments]==CAPS and [s['meter']['charged'] for s in segments]==CAPS,'exact cumulative caps')
        require([s['status'] for s in segments]==['PAUSED_BUDGET']*6+['COMPLETE'],'segment state sequence')
        require([s['completed'] for s in segments]==[0,0,0,0,1,1,9] and [s['pending'] for s in segments]==[0,0,1,1,1,1,0],'segment result state')
        require(all(s['bindings']==segments[0]['bindings'] and s['installation']==installation_pin for s in segments),'stable service identity')
        require(all(s['meter']['integrity']=='ok' and sum(s['meter']['roles'].values())==s['meter']['charged'] for s in segments),'segment ledger integrity')
        require(all(s['workers'][r]['epoch']==s['bindings'][r]['epoch'] and s['workers'][r]['exit'] is not None for s in segments for r in ROLES),'worker closures')
        require(sorted((r['role'],r['wire_seq']) for s in segments for r in s['refusals'])==sorted((r['role'],r['wire_seq']) for r in refusals),'pause evidence')
        save(out/'restart-segments.json',[{k:v for k,v in s.items() if k!='bindings'} for s in segments])
    elif name=='live':
        require(init==0 and grants==[(f'plan:{i}',a,b) for i,(a,b) in enumerate(zip(CAPS,CAPS[1:]),1)],'live grants')
        ev=[json.loads(l) for l in (w/'BUDGET_EVENTS.jsonl').read_text().splitlines()];pauses=[e for e in ev if e['event']=='PAUSED_BUDGET']
        require([e['cap'] for e in pauses]==CAPS[:-1] and [e['charged'] for e in pauses]==CAPS[:-1],'live pauses')
        require(sorted((f['role'],f['wire_seq']) for p in pauses for f in p['refusals'])==sorted((r['role'],r['wire_seq']) for r in refusals),'live refusals')
        save(out/'live-budget-events.json',ev)
    else:require(init is None and not grants and not refusals,'unlimited baseline')
    save(out/(name+'-origin-ledger-projection.json'),dict(origins=origins,charges=charges,grants=grants))
    save(out/(name+'-normalized-results.json'),normalize(saved));save(out/(name+'-refusals.json'),refusals)
    return dict(results=9,charges=len(charges),roles=roles,effects=effects,refusals=len(refusals),sqlite_checks=len(dbs),regression='9/9',operation_ids='159/159')

def verify_installation(installation, work):
    installation, work = Path(installation).resolve(), Path(work).resolve()
    require(not work.exists() and not work.is_relative_to(installation), "Use a new work directory")
    work.mkdir(parents=True, mode=0o700)
    out = work / "evidence"
    out.mkdir()
    installation_pin = sha(installation / "MANIFEST-SHA256.json")
    env = dict(os.environ)
    env.pop("P1_TECH_001_CAP", None)
    env.pop("P1_TECH_001", None)

    def proc(name, args, code=0, marker=None):
        log = work / (name + ".log")
        print("RUN " + name, flush=True)
        with log.open("xb") as stream:
            p = subprocess.run([sys.executable, "-I", "-B", "-S", str(installation / "run.py"),
                                *map(str, args)], env=env, stdout=stream, stderr=subprocess.STDOUT)
        require(p.returncode == code or (code == "failure" and p.returncode not in (0, 75)),
                f"{name}: unexpected exit {p.returncode}; see {log}")
        if marker:
            require(marker in log.read_text(), f"{name}: missing {marker}")

    proc("installation-before", ["verify"], marker="MANIFEST=956/956 PASS")
    w = work / "reopen"
    neg = []

    def retry(name, cap, prev, grant, marker):
        before = sha(w / "RESTART-SEAL.json") if (w / "RESTART-SEAL.json").exists() else None
        b = sha(w / "PRIVATE/P1-BUDGET.sqlite")
        proc(name, ["restart-run", "--work", w, "--cap", cap, "--resume",
                    "--previous-cap", prev, "--grant-id", grant], "failure", marker)
        require((sha(w / "RESTART-SEAL.json") if (w / "RESTART-SEAL.json").exists() else None) == before
                and sha(w / "PRIVATE/P1-BUDGET.sqlite") == b, name + " mutated state")
        neg.append(dict(test=name, status="PASS", reason=marker))

    for i, cap in enumerate(CAPS):
        args = ["restart-run", "--work", w, "--cap", cap]
        if i:
            args += ["--resume", "--previous-cap", CAPS[i-1], "--grant-id", f"stage-{cap}"]
        proc(f"segment-{i+1}", args, 75 if i < 6 else 0,
             "P1_RESTART_STATUS=" + ("PAUSED_BUDGET" if i < 6 else "COMPLETE"))
        if i == 0:
            retry("stale-grant", 4, 1, "bad-prev", "RESTART_STALE_GRANT")
            retry("decreasing-grant", 0, 0, "bad-cap", "RESTART_STALE_GRANT")
            p = w / "requests.json"
            raw = p.read_bytes()
            p.write_bytes(raw + b"\n")
            retry("changed-state", 4, 0, "bad-state", "RESTART_CHANGED_STATE")
            p.write_bytes(raw)
            with (w / "RESTART.lock").open("a+b") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                retry("concurrent-supervisor", 4, 0, "bad-lock", "RESTART_SUPERVISOR_BUSY")
            p = w / "RESTART-SEAL.json"
            raw = p.read_bytes()
            p.unlink()
            retry("unsealed-session", 4, 0, "bad-seal", "RESTART_UNSEALED")
            p.write_bytes(raw)
        if i == 1:
            retry("repeated-grant", 12, 4, "stage-4", "RESTART_REPEATED_GRANT")
    retry("completed-session", 200, 159, "late", "RESTART_NOT_PAUSED_OR_CHANGED_SOURCE")

    plan = work / "plan.json"
    save(plan, CAPS + [200])
    live = work / "live"
    proc("live-group", ["run", "--work", live, "--budget-plan", plan])
    unlimited = work / "unlimited"
    proc("unlimited", ["run", "--work", unlimited])
    stopped = work / "zero"
    proc("zero-cap", ["run", "--work", stopped, "--cap", 0], 75, "P1_SESSION_STATUS=STOPPED_BUDGET")
    require(rows(stopped / "PRIVATE/P1-BUDGET.sqlite", "SELECT count(*) FROM charges") == [(0,)],
            "Zero-cap admission")

    runs = {n: inspect(p, out, n, installation_pin)
            for n, p in [("reopen", w), ("live", live), ("unlimited", unlimited)]}
    sys.path.insert(0, str(installation / "runtime/r016/KOD"))
    from P1_BUDGET_PROTOCOL import is_stop, BODY, MARKER
    from types import SimpleNamespace
    line = MARKER + json.dumps(BODY)
    cases = [(75, line, "", True), (1, line, "", False), (75, "", "", False),
             (75, line + "\n" + line, "", False), (75, line + "\nC76_RESULT={}", "", False),
             (75, line, "unrelated error", False), (75, MARKER + "{}", "", False)]
    for rc, stdout, stderr, expected in cases:
        require(is_stop(SimpleNamespace(returncode=rc, stdout=stdout, stderr=stderr)) == expected,
                "Typed refusal protocol regression")
    boundary = {}
    test_env = dict(env, P1_BUDGET_TEST_CODE=str(installation / "runtime/r016/KOD"))
    for name in ("test_ledger", "test_grants", "test_node"):
        args = [sys.executable, "-I", "-B", "-S", str(HERE / "tests" / (name + ".py"))]
        if name == "test_node":
            args += [str(installation), str(unlimited)]
        print("RUN " + name, flush=True)
        result = subprocess.run(args, env=test_env, capture_output=True, text=True)
        (work / (name + ".log")).write_text(result.stdout + "\n" + result.stderr, encoding="utf-8")
        require(result.returncode == 0, name + " failed")
        boundary[name] = json.loads(result.stdout)
    save(out / "boundary-tests.json", boundary)
    save(out / "negative-tests.json", neg)
    save(out / "protocol-tests.json", dict(cases=len(cases), status="PASS"))
    proc("installation-after", ["verify"], marker="MANIFEST=956/956 PASS")
    require(sha(installation / "MANIFEST-SHA256.json") == installation_pin, "Installation changed")
    result = dict(status="PASS_PUBLIC_VARIANT_PILOT", runs=runs, negative_tests=len(neg),
                  protocol_tests=len(cases), boundary_tests=3, zero_cap="PASS", controlled_restarts=6,
                  installation_manifest_sha256=installation_pin, platform=platform.platform(),
                  machine=platform.machine(), python=sys.version,
                  scope="Same sealed local R014 research session; no unsealed crash recovery or external-effect guarantee.")
    save(out / "integration-audit.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--repository", type=Path)
    source.add_argument("--installation", type=Path)
    p.add_argument("--work", type=Path, required=True)
    a = p.parse_args()
    work = a.work.resolve()
    if a.repository:
        require(not work.exists() and not work.is_relative_to(a.repository.resolve()), "Use a new work path")
        work.mkdir(parents=True)
        dest = work / "installation"
        assembly = assemble(a.repository, dest)
        save(work / "assembly.json", assembly)
        verify_installation(dest, work / "acceptance")
    else:
        verify_installation(a.installation, work)
