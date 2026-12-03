"""Check ordering and causal provenance against the actual C81 journals."""
from contextlib import closing
import json, sqlite3
from git_stages import digest, encode, must


def verify(work):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as conn:
        events=[(i,op,json.loads(body)) for i,op,body in conn.execute("select seq,op,payload from events where domain='JOINT' order by seq")]
        def one(op,field,value):
            found=[i for i,name,obj in events if name==op and obj.get(field)==value]
            must(len(found)==1,'non-unique proof '+op)
            return found[0]
        original,sha=conn.execute('select body,digest from c70_original').fetchone()
        e1=json.loads(original)
        must(digest(original.encode())==sha and e1['label']=='ALLOW','E1 result and trace')
        cps=e1['checkpoints']
        must([cp['body']['stage'] for cp in cps]==[1,2] and all(
            digest(encode(cp['body']).encode())==cp['digest'] and cp['body']['source']==e1['id']
            for cp in cps),'checkpoint identities')
        first=one('70_ORIGINAL_Y1_CONSUMED','id','q1-001')
        reference=one('PAID','id','q1-001/REFERENCE/PAID')
        must(one('70_ORIGINAL_E1_SEALED','id',e1['id'])<first<reference,'initial effect before physical E2')
        jobs=[(s,json.loads(j)) for s,j in conn.execute('select stage,data from l_repairs')]
        must(len(jobs)==1 and jobs[0][0]=='DONE','local repair')
        repair=jobs[0][1]
        must(repair['e2_label']=='DENY' and set(repair['delta_fields'])=={'checkout.depth','source.revision'},'contrast')
        subsets=list(conn.execute('select mask,paid_id,record from l_subsets'))
        for mask,paid_id,record in subsets:
            rec=json.loads(record)
            must(set(json.loads(mask))==set(rec['patch']) and rec['source']==e1['id'] and
                 rec['checkpoint']['digest']==cps[-1]['digest'] and rec['stage']==2 and
                 reference<one('PAID','id',paid_id),'counterfactual trace')
        must(len(subsets)==3 and all({t['field'] for t in m['terms']}==set(repair['delta_fields'])
             for m in repair['models']),'relational family')
        families=conn.execute('select domain,count(*) from family group by domain').fetchall()
        must(dict(families)=={'JOINT':2,'PREP_A':1,'PREP_B':1},'local replacement')
        certs=list(conn.execute("select label,box from certificates where domain='JOINT' and revision=2"))
        must({c[0] for c in certs}=={'ALLOW','DENY'},'child certificates')
        issued=max(i for i,name,_ in events if name=='CERTIFIED')
        reuses=[]
        for (payload,) in conn.execute('select body from c76_results order by rowid'):
            out=json.loads(payload)
            if out['historical_result']['mode']=='YCHILD_REUSE':
                rid=out['request_id']
                pending=one('CROSS_PENDING','id',rid)
                ack=one('DURABLE_ACK','id',rid)
                post=one('PAID','id',rid+':POST')
                final=one('76_RESULT_COMMITTED','request_id',rid)
                must(issued<pending<ack<post<final,'child effect or verification out of order')
                reuses.append(rid)
        must(reuses,'no child used')
        return {'checkpoint_stages':[1,2],'initial_effect_before_physical_E2':True,
                'delta_fields':repair['delta_fields'],'subsets_from_original_cp2':len(subsets),
                'models_remaining':len(repair['models']),'family_revisions':dict(families),
                'issued_children':sorted(x[0] for x in certs),'child_ack_then_physical_then_result':reuses}
