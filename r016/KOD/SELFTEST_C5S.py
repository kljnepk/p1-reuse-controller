"""60 unit tests; none is a live origin experiment or a power-failure test."""
from __future__ import annotations
import copy,json,sqlite3,tempfile,types,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import SELFTEST_C5R as inherited
from SELFTEST_C5Q import fixture,ck,rejected
from DELIVERY_C5S import deliver
from GATE_C5S import execute,step
from FAMILY_C5S import (family_from_paid,condition,consensus,publish,extend_schema,proof_validate,
                       DENY_BOX,G1,AX,POLICY,dg,js)
from H_C5O import family

def main():
    inherited.deliver=deliver;inherited.gate_execute=execute;inherited.main()
    cases=[];code=Path(__file__).resolve().parent
    h=[{'id':'R_65_'+str(t),'kind':'REL','b':65,'t':t} for t in (58,59,60,61)]
    pt=lambda b,c,a:{'balance':b,'credit':c,'amount':a,'vip':True}
    checks=[('empty_no_vacuous_truth',consensus([],pt(70,30,28)) is None),
            ('all_allow',consensus(h,pt(70,30,28))=='ALLOW'),('all_deny',consensus(h,pt(63,23,29))=='DENY'),
            ('disagreement',consensus(h,pt(65,23,29)) is None),
            ('majority_not_enough',consensus([h[0],h[1],h[3]],pt(65,23,29)) is None),
            ('exact_g1_in_child',condition(h,'ALLOW')['g1']==G1),
            ('and_not_or',condition(h,'ALLOW')['op']=='AND'),
            ('fixed_concrete_result',condition(h,'DENY')['all_predictions_equal']=='DENY')]
    for name,ok in checks:ck(ok,name);cases.append(name)
    protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions']['MESH_2']
    m={'label':'DENY','tenant':'MESH_2','bundle_sha':'test','box':DENY_BOX,'old_g1':G1,'g1_sha':dg(G1),
       'topology_sha':dg(spec),'policy_sha':dg(POLICY),'kind':'PINNED_POLICY_VETO_UPPER_ENVELOPE',
       'upper':pt(65,23,29)}
    ck(proof_validate(m,protocol,'test'),'deny_mathematical_proof');cases.append('deny_mathematical_proof')
    for name in ('range_widen','boolean_bound','wrong_policy','wrong_upper','nonuniform_deny'):
        bad=copy.deepcopy(m)
        if name=='range_widen':bad['box']['balance'][0]=62
        elif name=='boolean_bound':bad['box']['balance'][0]=True
        elif name=='wrong_policy':bad['policy_sha']='bad'
        elif name=='wrong_upper':bad['upper']['balance']=64
        else:bad['box']['credit'][1]=30;bad['upper']['credit']=30
        rejected(lambda:proof_validate(bad,protocol,'test'));cases.append(name)
    with tempfile.TemporaryDirectory(prefix='P1_C5S_UNIT_') as td:
        db=Path(td)/'CASE.sqlite';c=fixture(db);extend_schema(c)
        x=pt(65,23,29)
        for label in ('ALLOW','DENY'):
            c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?)',(label,'ep1',js(x),label,js({'fixture':'UNIT_ONLY'}),'UNIT_ONLY'))
        ck(family_from_paid(c,['ALLOW','DENY'])==[],'logical_contradiction_empty');cases.append('logical_contradiction_empty')
        w=types.SimpleNamespace(epoch='ep1',worker_sha='w',progsha='p',code=code)
        f,new=publish(c,w,2,[],['ALLOW','DENY'],{'ALLOW':'ALLOW','DENY':'DENY'},{});ck(new=={},'empty_no_children');cases.append('empty_no_children')
        ck(c.execute("SELECT status FROM fences WHERE tenant='MESH_2'").fetchone()[0]=='OFF_EMPTY_H','empty_branch_off');cases.append('empty_branch_off')
        ck(step(db,'issue','NO_REUSE','missing',x)['status']=='DENIED','empty_denies_reuse');cases.append('empty_denies_reuse')
        ck(step(db,'fallback','UNIT_FALLBACK','DENY',x)['status']=='PAID_ISSUED' and deliver(db,'UNIT_FALLBACK')['effect_created'],'empty_routes_paid_not_reuse');cases.append('empty_routes_paid_not_reuse')
        # A stale family publisher is rejected and its partial writes are rolled back.
        before=c.execute('SELECT id,status FROM family_versions').fetchall()
        rejected(lambda:publish(c,w,2,[],['ALLOW','DENY'],{'ALLOW':'ALLOW','DENY':'DENY'},{}))
        ck(c.execute('SELECT id,status FROM family_versions').fetchall()==before,'stale_publish_rollback');cases.append('stale_publish_rollback');c.close()
    ck(len(cases)==20,'UNIT_COUNT')
    print('C5S_SELFTEST=60_OF_60_PASS',flush=True)
    print(js({'status':'PASS_SELFTEST_C5S','inherited_delivery_and_selector':40,'family_cases':cases,'physical_origin_calls':0}),flush=True)
if __name__=='__main__':main()
