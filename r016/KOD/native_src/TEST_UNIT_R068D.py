"""Offline exact-witness guard unit: mutable evidence must fail closed."""
from __future__ import annotations
import argparse,importlib,json,shutil,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]


def main(native):
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state
    from EARLY_R067B import install as early
    from DELAYED_R068A import install as delayed
    from RECOVER_R068C import install as recover
    from GUARD_R068D import install as guard
    for f in (state,early,delayed,recover,guard):f(rt)
    sc=Path(native)
    with tempfile.TemporaryDirectory(prefix='r068d_guard_unit_') as d:
        root=Path(d);dbfile=root/'db.sqlite';shutil.copyfile(sc/'authority.sqlite',dbfile)
        cfg=rt.Configuration(json.loads((sc/'PROTOCOL.json').read_text()))
        endpoints=rt.b.WorkflowEndpoints(*['http://127.0.0.1:1/'+n for n in
                                  ('normalize','context','prepare','opaque_origin')])
        cl=rt.c.WireClient(root/'WIRE.jsonl',2000)
        cl.wire=[json.loads(s) for s in (sc/'RAW_HTTP.jsonl').read_text().splitlines() if s]
        db=rt.c.Store(dbfile)
        adapter=rt.Adapter(cfg=cfg,endpoints=endpoints,client=cl,store=db)
        engine=rt.Controller(db,adapter,cfg.p,replay='CHECKPOINT')
        report=json.loads((sc/'R068C_REVIEW.json').read_text())
        rec=engine._recovery_row(report['original_late_execution'])
        branch=rec['branch'];children=[db.get('classes',name) for name in rec['activated_children']]
        def matching_route(request):
            rows=[r for r in children if rt.c.b.eval_relation(r['predicate'],request)]
            assert len(rows)==1,len(rows)
            r=rows[0]
            return dict(route='REUSE',class_id=r['class_id'],branch=r['branch'],
                        class_revision=r['revision'],generation=r['generation'],
                        result=r['stored_result'])
        witnesses={tuple(x['request'][k] for k in rt.RAW) for x in rec['selection']}
        item=next(v for v in rec['validation'] if v['truth']=='DENY' and
                  tuple(v['request'][k] for k in rt.RAW) not in witnesses)
        raw=item['request']; req=cfg.request('MESH_1','R068D_UNIT_PROVEN',[raw[k] for k in rt.RAW])
        route=matching_route(req)
        assert engine._r068d_allowed(route,req) is True,'VALID_EVIDENCE_NOT_ACCEPTED'
        cases=1
        # An unobserved point within the learned box must not reuse.
        for coords in ((50,20,30,True),(62,22,30,True)):
            q=cfg.request('MESH_1','R068D_UNIT_UNKNOWN',coords)
            r=matching_route(q)
            assert engine._r068d_allowed(r,q) is False,'UNKNOWN_POINT_REUSED'
            cases+=1
        # Corrupt in-memory wire even though DB still claims VALIDATED.
        seq=item['http_seq'];entry=cl.wire[seq-1];backup=entry['response']['result']
        entry['response']['result']='ALLOW' if backup=='DENY' else 'DENY'
        assert engine._r068d_allowed(route,req) is False,'WIRE_TAMPER_ACCEPTED';cases+=1
        entry['response']['result']=backup
        assert engine._r068d_allowed(route,req) is True
        # Remove exact evidence after activation: no stale cache is acceptable.
        reduced=json.loads(rt.c.canon(rec))
        reduced['validation']=[v for v in rec['validation'] if
                       tuple(v['request'][k] for k in rt.RAW)!=tuple(raw[k] for k in rt.RAW)]
        with db.tx():engine._recovery_write(rec['id'],reduced)
        assert engine._r068d_allowed(route,req) is False,'REMOVED_WITNESS_ACCEPTED';cases+=1
        with db.tx():engine._recovery_write(rec['id'],rec)
        assert engine._r068d_allowed(route,req) is True
        # Tamper the class revision.
        route2=dict(route,class_revision=route['class_revision']+1)
        assert engine._r068d_allowed(route2,req) is False,'STALE_CLASS_REVISION_ACCEPTED';cases+=1
        # Disable branch: even a real witness cannot bypass quarantine.
        old=db.get('branches',branch);bad=json.loads(rt.c.canon(old));bad['state']='OFF'
        with db.tx():db.put('branches',branch,bad)
        assert engine._r068d_allowed(route,req) is False,'OFF_BRANCH_ACCEPTED';cases+=1
        with db.tx():db.put('branches',branch,old)
        # Deleted recovery proof must never be compensated by remembered pointer.
        with db.tx():db.conn.execute('DELETE FROM p1_r068c_recoveries WHERE id=?',(rec['id'],))
        assert engine._r068d_allowed(route,req) is False,'DELETED_RECOVERY_REUSED';cases+=1
        db.close();cl.close()
    print(f'R068D_OFFLINE_GUARD_UNIT=PASS; CHECKS={cases}; NO_HTTP',flush=True)
    return cases

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--native',type=Path,required=True)
    args=parser.parse_args();main(args.native)
