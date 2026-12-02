"""84 bounded unit/regression cases. Physical-origin evidence is tested only in RUN/AUDIT."""
from pathlib import Path
import sys,tempfile,types,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import SELFTEST_C5S as previous
from SELFTEST_C5Q import fixture,ck,rejected,stored
from FAMILY_C5T import family_from_paid,extend_schema,publish,consensus,dg,js,G1
from H_C5T import family,challenge,predict
from GATE_C5T import step
from DELIVERY_C5S import deliver

def main():
    previous.main()
    cases=[]
    def test(name,condition):ck(condition,name);cases.append(name)
    fam=family();q={'balance':65,'credit':24,'amount':29,'vip':True}
    hs=[h for h in fam if h['id'] in ('R_65_58','R_65_60')]
    test('coarse_23_h',len(fam)==23)
    test('no_truth_model_added',not any(h['id']=='R_65_61' for h in fam))
    test('all_sum_thresholds_even',all(h.get('t',0)%2==0 for h in fam))
    test('deterministic_challenge',challenge(hs,set(),G1)==q)
    test('seen_challenge_skipped',challenge(hs,{dg(q)},G1)!=q)
    test('empty_challenge_none',challenge([],set(),G1) is None)
    test('consensus_is_not_proof',consensus(hs,q)=='ALLOW')
    test('empty_no_vacuous_truth',consensus([],q) is None)
    with tempfile.TemporaryDirectory(prefix='P1_C5T_UNIT_') as td:
        db=Path(td)/'unit.sqlite';c=fixture(db);extend_schema(c)
        # Contradictory mocked rows for unit testing only; live run has no conflicting origin.
        for label in ('ALLOW','DENY'):
            c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?)',(label,'ep1',js(q),label,js({'mock':'UNIT_NOT_ORIGIN'}),'UNIT_ONLY'))
        w=types.SimpleNamespace(epoch='ep1',worker_sha='w',progsha='p',code=Path(__file__).resolve().parent)
        old=family_from_paid(c,['ALLOW'])
        rejected(lambda:publish(c,w,2,old,['ALLOW'],{'ALLOW':'ALLOW','DENY':'DENY'},{}))
        test('stale_evidence_rejected',c.execute('SELECT count(*) FROM family_versions').fetchone()[0]==0)
        test('failed_publish_keeps_revision',c.execute('SELECT revision FROM fences').fetchone()[0]==2)
        fid,new=publish(c,w,2,[],['ALLOW','DENY'],{'ALLOW':'ALLOW','DENY':'DENY'},{})
        test('empty_publish_has_no_children',not new and c.execute('SELECT count(*) FROM children').fetchone()[0]==0)
        test('empty_sets_off_state',c.execute('SELECT status FROM fences').fetchone()[0]=='OFF_EMPTY_H')
        test('empty_cancels_pending',c.execute('SELECT status FROM effects WHERE id=\'test\'').fetchone()[0]=='CANCELLED')
        test('off_refuses_class_reuse',step(db,'issue','new','missing',q)['status']=='DENIED')
        test('off_fallback_missing_refused',step(db,'fallback','missing','absent',q)['status']=='DENIED')
        test('off_fallback_wrong_coord_refused',step(db,'fallback','wrong','DENY',{**q,'amount':28})['status']=='DENIED')
        test('off_allows_matching_paid_result',step(db,'fallback','old','DENY',q)['status']=='PAID_ISSUED')
        test('physical_fallback_delivered',deliver(db,'old')['effect_created'])
        test('fallback_retry_no_new_effect',deliver(db,'old')['status']=='ALREADY_ACKED')
        before=c.execute('SELECT id,status FROM family_versions').fetchall()
        rejected(lambda:publish(c,w,2,[],['ALLOW','DENY'],{'ALLOW':'ALLOW','DENY':'DENY'},{}))
        test('cas_failure_preserves_state',c.execute('SELECT id,status FROM family_versions').fetchall()==before)
        c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?)',('OLD','ep0',js(q),'DENY',js({'mock':'UNIT_NOT_ORIGIN'}),'UNIT_ONLY'))
        test('old_epoch_paid_denied',step(db,'fallback','old_epoch','OLD',q)['status']=='DENIED')
        evid=['ALLOW','DENY','OLD']
        c.execute("UPDATE fences SET repair_sha='OTHER' WHERE tenant='MESH_2'")
        rejected(lambda:publish(c,w,3,[],evid,{'ALLOW':'ALLOW','DENY':'DENY'},{},fid))
        test('current_parent_required',c.execute('SELECT revision FROM fences').fetchone()[0]==3)
        c.execute("UPDATE fences SET repair_sha=? WHERE tenant='MESH_2'",(fid,))
        rejected(lambda:publish(c,w,3,[],evid,{'ALLOW':'ALLOW','DENY':'DENY'},{}))
        test('existing_family_cannot_be_new_root',c.execute('SELECT count(*) FROM family_versions').fetchone()[0]==1)
        fid2,new2=publish(c,w,3,[],evid,{'ALLOW':'ALLOW','DENY':'DENY'},{},fid)
        test('repeat_empty_still_off',not new2 and c.execute('SELECT status FROM fences').fetchone()[0]=='OFF_EMPTY_H')
        c.close()
    ck(len(cases)==24,'C5T_UNIT_COUNT')
    print('C5T_SELFTEST=84_OF_84_PASS',flush=True)
    print(js({'status':'PASS_SELFTEST_C5T','inherited_cases':60,'new_cases':cases,'physical_origin_calls':0}),flush=True)
if __name__=='__main__':main()
