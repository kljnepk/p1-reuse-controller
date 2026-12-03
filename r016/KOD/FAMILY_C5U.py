"""C5U: guarded publication of a new finite language after an empty family. No truth oracle in the hypothesis learner.
All children carry G1 AND unanimity with a particular real source result.
Publishing is one transaction: old children/certificates go OFF before new ones go ON.
"""
from __future__ import annotations
import hashlib,json,sqlite3
from pathlib import Path
from LANGUAGE_C5U import family,predict,fit,generate,refine,COARSE,PLAN,validation_points
from COMMON_C5R import G1,BOX,POLICY,AX,bundle,graph,flow_ok
from CLIENT_C5R import paid,event

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def ck(x,msg):
    if not x:raise ValueError('FAMILY_C5U_'+msg)
def models_id(hs):return dg(sorted(hs,key=lambda h:h['id']))
def inside(q,b):return q.get('vip') is True and all(type(q.get(k)) is int and b[k][0]<=q[k]<=b[k][1] for k in AX)
def consensus(hs,q):
    if not hs:return None
    labels={predict(h,q) for h in hs}
    return next(iter(labels)) if len(labels)==1 else None

# Larger, explicitly declared safe range, still strictly inside unchanged G1.
BOX={'balance':[67,70],'credit':[27,30],'amount':[27,30],'vip':True}
DENY_BOX={'balance':[63,65],'credit':[22,23],'amount':[29,30],'vip':True}

def extend_schema(c):
    c.executescript('''
      CREATE TABLE family_versions(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
          h_sha TEXT NOT NULL,models TEXT NOT NULL,g1 TEXT NOT NULL,sources TEXT NOT NULL,
          evidence TEXT NOT NULL,parent_id TEXT,status TEXT NOT NULL);
      CREATE TABLE children(id TEXT PRIMARY KEY,family_id TEXT NOT NULL,epoch TEXT NOT NULL,
          revision INT NOT NULL,label TEXT NOT NULL,condition TEXT NOT NULL,
          source_id TEXT NOT NULL,source_sha TEXT NOT NULL,status TEXT NOT NULL);
      CREATE TABLE child_certificates(cert_id TEXT PRIMARY KEY,child_id TEXT NOT NULL);
      CREATE TABLE effect_kinds(id TEXT PRIMARY KEY,kind TEXT NOT NULL,evidence_id TEXT NOT NULL);
    ''')

def family_from_paid(c,ids):
    ck(type(ids) is list and ids and len(ids)==len(set(ids)),'EVIDENCE_IDS')
    hs=family()
    for rid in ids:
        r=c.execute('SELECT coord,label FROM paid WHERE id=?',(rid,)).fetchone();ck(r,'MISSING_PAID')
        hs=[h for h in hs if predict(h,json.loads(r[0]))==r[1]]
    return hs

def condition(hs,label):
    return {'op':'AND','g1':G1,'all_predictions_equal':label,'models':sorted(hs,key=lambda h:h['id'])}

def proof_validate(m,protocol,binding):
    """Pure scope proof; no origin calls and no full-domain target execution."""
    box=m['box'];label=m['label']
    ck(label in ('ALLOW','DENY') and m['old_g1']==G1 and m['g1_sha']==dg(G1),'G1_BIND')
    ck(type(box) is dict and set(box)==set(AX)|{'vip'} and box['vip'] is True,'BOX_FIELDS')
    ck(all(type(box[k]) is list and len(box[k])==2 and all(type(v) is int for v in box[k]) and
       G1[k][0]<=box[k][0]<=box[k][1]<=G1[k][1] for k in AX),'NO_G1_WIDEN')
    spec=protocol['profile_definitions']['MESH_2']
    ck(m['bundle_sha']==binding and m['tenant']=='MESH_2' and m['topology_sha']==dg(spec) and m['policy_sha']==dg(POLICY),'TRUST_BIND')
    if label=='ALLOW':
        ck(m['kind']=='FEASIBLE_LOWER_GRAPH_AND_POLICY','ALLOW_KIND')
        lo={k:box[k][1 if k=='amount' else 0] for k in AX};lo['vip']=True
        ck(m['lower_graph']==graph(spec,lo),'LOWER_GRAPH')
        flow_ok(m['lower_graph'],m['edge_flows'],m['flow_value'])
        ck(m['flow_value']>=box['amount'][1] and box['balance'][0]>=POLICY['balance_floor'] and
           box['balance'][0]+box['credit'][0]-box['amount'][1]>=POLICY['combined_floor'],'ALLOW_ALL_POINTS')
    else:
        ck(m['kind']=='PINNED_POLICY_VETO_UPPER_ENVELOPE','DENY_KIND')
        upper={'balance':box['balance'][1],'credit':box['credit'][1],'amount':box['amount'][0],'vip':True}
        ck(m['upper']==upper and (upper['balance']<POLICY['balance_floor'] or
           upper['balance']+upper['credit']-upper['amount']<POLICY['combined_floor']),'DENY_ALL_POINTS')
    return True

def fresh_math(c,w,prefix):
    protocol=json.loads((w.code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions']['MESH_2']
    proofs={}
    for label,box in [('ALLOW',BOX),('DENY',DENY_BOX)]:
        rr=[]
        for side in ('LO','HI'):
            pt={k:box[k][(1 if side=='LO' else 0) if k=='amount' else (0 if side=='LO' else 1)] for k in AX};pt['vip']=True
            if label=='DENY':pt={'balance':63 if side=='LO' else 64,'credit':22 if side=='LO' else 23,'amount':30 if side=='LO' else 29,'vip':True}
            rid=prefix+':'+label+':'+side;r=paid(c,w,rid,pt);ck(r['label']==label,'BOUNDARY_RESULT');rr.append((rid,r))
        m={'label':label,'tenant':'MESH_2','bundle_sha':w.progsha,'box':box,'old_g1':G1,'g1_sha':dg(G1),
           'topology_sha':dg(spec),'policy_sha':dg(POLICY)}
        if label=='ALLOW':
            r=rr[0][1];m.update(kind='FEASIBLE_LOWER_GRAPH_AND_POLICY',lower_graph=r['prepared']['flow_graph'],
               edge_flows=r['origin_receipt']['edge_flows'],flow_value=r['origin_receipt']['max_flow'])
        else:m.update(kind='PINNED_POLICY_VETO_UPPER_ENVELOPE',upper={k:box[k][0 if k=='amount' else 1] for k in AX}|{'vip':True},
            paid_anchors=[r['coord'] for _,r in rr],anchor_role='PAID_CONSENSUS_CHECKS_NOT_EXTREMA')
        proof_validate(m,protocol,w.progsha);proofs[label]={'math':m,'lo':rr[0][0],'hi':rr[1][0]}
    return proofs

def recover(c,w,expected_revision,hs,evidence,sources,proofs,parent_id=None,validation_ids=None):
    hs=sorted(hs,key=lambda h:h['id']);ck(hs==sorted(family_from_paid(c,evidence),key=lambda h:h['id']),'EXACT_ELIMINATION')
    ck(hs,'EMPTY_CANDIDATE_STAYS_OFF')
    ck(parent_id is not None,'EMPTY_PARENT_REQUIRED')
    prev=c.execute('SELECT models,status FROM family_versions WHERE id=?',(parent_id,)).fetchone()
    ck(prev and json.loads(prev[0])==[] and prev[1]=='OFF_EMPTY_H','EMPTY_PARENT_REQUIRED')
    ck(set(proofs)=={'ALLOW','DENY'},'TWO_RANGE_PROOFS_REQUIRED')
    ck(type(validation_ids) is dict and set(validation_ids)=={'ALLOW','DENY'} and
       len(set(validation_ids.values()))==2,'TWO_FRESH_VALIDATIONS_REQUIRED')
    proposal=c.execute('SELECT proposal_json FROM recovery_proposals WHERE id=?',('U:PROPOSAL',)).fetchone()
    ck(proposal,'PROPOSAL_REQUIRED');proposal=json.loads(proposal[0])
    ck(proposal['grammar']==refine(COARSE) and proposal['plan']==PLAN and proposal['parent_id']==parent_id,'FROZEN_LANGUAGE')
    ck(proposal['models']==hs,'CANDIDATE_REQUIRES_NEW_PROPOSAL')
    validation_content={}
    for label,rid in validation_ids.items():
        r=c.execute('SELECT epoch,coord,label,receipt,kind FROM paid WHERE id=?',(rid,)).fetchone()
        ck(r and r[0]==w.epoch and r[2]==label and r[4]=='SELECT_RESUME','VALIDATION_EPOCH_KIND_LABEL')
        pt=json.loads(r[1]);ck(pt==proposal['validation_points'][label] and consensus(hs,pt)==label,'VALIDATION_POINT_AND_H')
        validation_content[label]={'id':rid,'coord':pt,'receipt_sha':dg(json.loads(r[3]))}
    ck(len({*validation_ids.values(),*sources.values(),*(pp[k] for pp in proofs.values() for k in ('lo','hi'))})==8,
        'SEPARATE_SOURCES_VALIDATIONS_AND_BOUNDARIES')
    observations=[(json.loads(x[0]),x[1]) for x in c.execute('SELECT coord,label FROM paid ORDER BY rowid')]
    ck(fit(observations,generate(COARSE))==[],'COARSE_FAILURE_MUST_REMAIN')
    ck(not {h['id'] for h in hs}&{h['id'] for h in generate(COARSE)},'NO_FALSIFIED_MODEL_RESURRECTION')
    vsha=dg(validation_content);lsha=dg(refine(COARSE))
    ck(set(sources)=={'ALLOW','DENY'},'SOURCES')
    revision=expected_revision+1;hsha=models_id(hs)
    obj={'epoch':w.epoch,'revision':revision,'h_sha':hsha,'models':hs,'g1':G1,'sources':sources,'evidence':evidence,'parent_id':parent_id,'language_sha':lsha,'validation_sha':vsha}
    fid=dg(obj);new={}
    # Validate expensive mathematics before acquiring write lock; repeat bindings inside.
    protocol=json.loads((w.code/'INPUTS/PROTOCOL_M3B.json').read_text())
    for p in proofs.values():proof_validate(p['math'],protocol,w.progsha)
    c.execute('BEGIN IMMEDIATE')
    try:
        ck(evidence==[r[0] for r in c.execute('SELECT id FROM paid ORDER BY rowid')],'ALL_CURRENT_EVIDENCE_REQUIRED')
        f=c.execute("SELECT epoch,revision,worker_sha,program_sha FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(tuple(f)==(w.epoch,expected_revision,w.worker_sha,w.progsha),'REVISION_CAS')
        ck(c.execute("SELECT status FROM fences WHERE tenant='MESH_2'").fetchone()[0]=='OFF_EMPTY_H','OFF_REQUIRED')
        current_parent=c.execute("SELECT repair_sha FROM fences WHERE tenant='MESH_2'").fetchone()[0]
        ck((parent_id is None and c.execute('SELECT count(*) FROM family_versions').fetchone()[0]==0) or parent_id==current_parent,'CURRENT_PARENT_REQUIRED')
        c.execute("UPDATE children SET status='REVOKED' WHERE status='ACTIVE'")
        c.execute("UPDATE certificates SET status='REVOKED' WHERE tenant='MESH_2' AND status='ACTIVE'")
        c.execute("UPDATE family_versions SET status='REVOKED' WHERE status='ACTIVE'")
        c.execute("UPDATE effects SET status='CANCELLED' WHERE tenant='MESH_2' AND status='PENDING' AND id NOT IN (SELECT id FROM receiver)")
        event(c,'S_OLD_CHILDREN_OFF',fid,{'from_revision':expected_revision,'to_revision':revision})
        state='ACTIVE' if hs else 'OFF_EMPTY_H'
        c.execute('INSERT INTO family_versions VALUES(?,?,?,?,?,?,?,?,?,?)',
            (fid,w.epoch,revision,hsha,js(hs),js(G1),js(sources),js(evidence),parent_id,state))
        c.execute('INSERT INTO recovery_bindings VALUES(?,?,?,?,?)',(fid,lsha,vsha,js(validation_content),dg(proposal)))
        if hs:
            for label in ('ALLOW','DENY'):
                sid=sources[label];sr=c.execute('SELECT epoch,label,receipt FROM paid WHERE id=?',(sid,)).fetchone()
                ck(sr and sr[0]==w.epoch and sr[1]==label,'SOURCE_EPOCH_LABEL')
                srcsha=dg(json.loads(sr[2]));co=condition(hs,label)
                ch={'family_id':fid,'epoch':w.epoch,'revision':revision,'label':label,'condition':co,'source_id':sid,'source_sha':srcsha}
                child=dg(ch);c.execute('INSERT INTO children VALUES(?,?,?,?,?,?,?,?,?)',
                    (child,fid,w.epoch,revision,label,js(co),sid,srcsha,'ACTIVE'))
                pp=proofs[label];m=pp['math'];msha=dg(m)
                for endpoint in (pp['lo'],pp['hi']):
                    er=c.execute('SELECT epoch,label FROM paid WHERE id=?',(endpoint,)).fetchone()
                    ck(er and tuple(er)==(w.epoch,label),'ENDPOINT_EPOCH')
                claim={'child_id':child,'family_id':fid,'tenant':'MESH_2','epoch':w.epoch,'revision':revision,
                     'label':label,'box':m['box'],'lo':pp['lo'],'hi':pp['hi'],'h_sha':hsha,
                     'worker_sha':w.worker_sha,'program_sha':w.progsha,'graph_proof_sha':msha,
                     'source_id':sid,'source_receipt_sha':srcsha,'g1_sha':dg(G1),'language_sha':lsha,'validation_sha':vsha}
                certid=dg(claim)
                c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                     (certid,'MESH_2',w.epoch,revision,label,js(m['box']),pp['lo'],pp['hi'],hsha,fid,w.worker_sha,w.progsha,'ACTIVE'))
                c.execute('INSERT INTO graph_proofs VALUES(?,?,?,?,?)',(certid,js(m),msha,sid,srcsha))
                c.execute('INSERT INTO child_certificates VALUES(?,?)',(certid,child))
                event(c,'S_CHILD_ON',child,{'family_id':fid,'certificate':certid,'claim':claim})
                new[label]=certid
        c.execute("UPDATE fences SET revision=?,status=?,h_sha=?,repair_sha=? WHERE tenant='MESH_2' AND revision=?",
            (revision,state,hsha,fid,expected_revision));ck(c.execute('SELECT changes()').fetchone()[0]==1,'PUBLISH_CAS')
        event(c,'S_FAMILY_PUBLISHED',fid,{'object':obj,'state':state,'children':new})
        c.execute('COMMIT');return fid,new
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise


def add_recovery_schema(c):
    c.executescript("""
      CREATE TABLE recovery_proposals(id TEXT PRIMARY KEY,proposal_json TEXT NOT NULL,proposal_sha TEXT NOT NULL);
      CREATE TABLE recovery_bindings(family_id TEXT PRIMARY KEY,language_sha TEXT NOT NULL,
          validation_sha TEXT NOT NULL,validation_json TEXT NOT NULL,proposal_sha TEXT NOT NULL);
    """)


def state_digest(c):
    names=[r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return dg({name:[list(row) for row in c.execute('SELECT * FROM "'+name+'" ORDER BY rowid')] for name in names})
