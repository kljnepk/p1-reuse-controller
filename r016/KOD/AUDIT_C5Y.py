"""Offline independent verification of C5Y's graph, two kinds of H and provenance.
Does not import RUN_C5Y, LEARN_C5Y, PROVE_C5Y, or SERVICE_C5Y.
Reuses C5X's independently written Edmonds-Karp checker only.
"""
from __future__ import annotations
import argparse,ast,base64,hashlib,itertools,json,sqlite3,tempfile,zipfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5X import ek,materialize,primal
PARENT='P1_R070C5Y_C5X_PERSISTENT_POLICY_IDENTIFIABILITY_R001_20261031'
PARENT_SHA='12e698316ad7b5577cc85eac10b3e0c22b661d01b2e2746c99506491a3bf5458'
AX=('balance','credit','amount')
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
E1={'balance':68,'credit':30,'amount':30,'vip':True}
E2={'balance':68,'credit':27,'amount':27,'vip':True}
ALLOW={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(v,w):
    if not v:raise AssertionError('AUDIT_C5Y_'+w)
def pts(box):
    for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        yield {'balance':b,'credit':c,'amount':a,'vip':True}
def coord(p):return tuple(p[k] for k in AX)
def pred(h,p):
    yes=p['vip'] and p['balance']>=h['b'] and p['balance']+p['credit']-p['amount']>=h['t']
    if h['kind']=='REL_CREDIT':yes &= p['credit']>=h['q']
    return 'ALLOW' if yes else 'DENY'
def old():return [{'id':f'R_{b}_{t}','kind':'REL','b':b,'t':t} for b in range(63,67) for t in range(65,73)]
def new():return [{'id':f'C_{b}_{t}_{q}','kind':'REL_CREDIT','b':b,'t':t,'q':q} for b in range(63,67) for t in range(65,73) for q in range(27,31)]
def fit(hs,rows):return [h for h in hs if all(pred(h,p)==y for p,y in rows)]
def oracle(policy,p):
    return 'ALLOW' if (p['vip'] and p['balance']>=policy['balance_floor']
         and p['balance']+p['credit']-p['amount']>=policy['combined_floor']
         and p['credit']>=policy['credit_floor']) else 'DENY'
def private_policy(code):
    tree=ast.parse(Path(code).read_text());values=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='private' for t in n.targets):
            values.append(ast.literal_eval(n.value))
    ck(len(values)==1 and set(values[0])=={'fixture_id','balance_floor','combined_floor','credit_floor','requires_vip'},'POLICY_AST')
    return values[0]

def audit(work,code,parent):
    work=Path(work);code=Path(code);parent=Path(parent)
    ck(sha(parent.read_bytes())==PARENT_SHA,'PARENT_PIN')
    with zipfile.ZipFile(parent) as z:
        root=PARENT;man=json.loads(z.read(root+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(man)==241 and len(z.namelist())==242,'PARENT_MANIFEST')
        for name,rec in man.items():
            b=z.read(root+'/'+name)
            ck(sha(b)==rec['sha256'] and len(b)==rec['bytes'],'PARENT_FILE_'+name)
            if name.startswith('KOD/'):
                ck(sha((code/name[4:]).read_bytes())==rec['sha256'],'PARENT_CODE_'+name)
        parentdb=z.read(root+'/WYNIKI/WORK/LIVE.sqlite')
    with tempfile.TemporaryDirectory(prefix='P1_C5Y_PARENT_') as d:
        path=Path(d)/'p.sqlite';path.write_bytes(parentdb)
        o=sqlite3.connect(path);o.row_factory=sqlite3.Row
        c=sqlite3.connect(work/'LIVE.sqlite');c.row_factory=sqlite3.Row
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE')
        with zipfile.ZipFile(parent) as zz:
            old_diag=zz.read(PARENT+'/WYNIKI/WORK/DIAGNOSTIC_RECEIVER.sqlite')
        diag=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite');diag.row_factory=sqlite3.Row
        with tempfile.TemporaryDirectory() as xd:
            dpath=Path(xd)/'d.sqlite';dpath.write_bytes(old_diag)
            orig_diag=sqlite3.connect(dpath)
            ck([tuple(r) for r in orig_diag.execute('select * from effects')]==[tuple(r) for r in diag.execute('select * from effects')],
               'PARENT_DIAGNOSTIC_UNCHANGED')
            orig_diag.close()
        wrong=diag.execute('SELECT * FROM y_wrong').fetchall()
        ck(len(wrong)==1 and wrong[0]['id']=='Y:E2_WRONG' and wrong[0]['e2coord']==js(E2)
           and wrong[0]['used_label']=='ALLOW' and wrong[0]['reference_label']=='DENY' and wrong[0]['action']=='PERMIT',
           'PHYSICAL_WRONG_CONSUMPTION')
        diag.close()
        old_events=[tuple(x) for x in o.execute('SELECT * FROM events ORDER BY seq')]
        new_events=[tuple(x) for x in c.execute('SELECT * FROM events ORDER BY seq LIMIT ?', (len(old_events),))]
        ck(len(old_events)==349 and old_events==new_events,'PARENT_EVENT_PREFIX')
        wrongseq=c.execute('SELECT seq FROM events WHERE op=? AND rid=?',('Y_DIAGNOSTIC_WRONG_CONSUMED','Y:E2_WRONG')).fetchone()
        paidseq=c.execute('SELECT seq FROM events WHERE op=? AND rid=?',('Y_PHYSICAL_ORIGIN','Y:E2')).fetchone()
        ck(wrongseq and paidseq and wrongseq['seq']<paidseq['seq'],'DIAGNOSTIC_PRECEDES_E2')
        for table in ('paid','observations','diagnostic','repairs','checkpoints','certificates','graph_proofs','preparations',
             'family_versions','children','child_certificates','selections','recovery_proposals','recovery_bindings',
             'w_root','w_cert','w_paid','w_issues','w_audits','w_episodes','w_recoveries',
             'x_episode','x_paid','x_family','x_cert','x_issue','x_post','x_guard'):
            ck([tuple(r) for r in o.execute('SELECT * FROM '+table)]==[tuple(r) for r in c.execute('SELECT * FROM '+table)],'PARENT_TABLE_'+table)
        for table in ('effects','receiver','effect_kinds','delivery_receipts'):
            oldrows=[tuple(r) for r in o.execute('SELECT * FROM '+table)]
            ck(oldrows==[tuple(r) for r in c.execute('SELECT * FROM '+table+' ORDER BY rowid LIMIT ?',(len(oldrows),))], 'PARENT_DURABLE_'+table)
        ck([tuple(r) for r in o.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==
           [tuple(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")],'UNTOUCHED_CONTROL')
        f=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(f['status']=='OFF' and f['revision']==17,'END_FENCE_OFF')
        ready=json.loads((work/'INTERACTION/READY.json').read_text())
        end=json.loads((work/'INTERACTION/END.json').read_text())
        code_sha=sha((code/'SERVICE_C5Y.py').read_bytes());p=private_policy(code/'SERVICE_C5Y.py')
        ck(ready['service_sha256']==code_sha==end['code_sha'] and
             ready['service_pid']==end['service_pid'] and end['exit']==0 and
             end['mode']=='CREDIT_INTERACTION' and
             ready['trust']=='LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION','PHYSICAL_SERVICE')
        epoch=dg({'nonce':ready['session_nonce'],'code':code_sha,'mode':'CREDIT_INTERACTION'})
        ck(end['epoch']==epoch,'EPOCH')
        spec=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())['profile_definitions']['MESH_2']
        http=[json.loads(s) for s in (work/'INTERACTION/HTTP.jsonl').read_text().splitlines()]
        certs=[json.loads(s) for s in (work/'INTERACTION/ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        ck(len(http)==end['events'],'HTTP_COUNT')
        ck(all(r['seq']==i and r['request_sha']==dg(r['payload']) and r['response_sha']==dg(r['response']) and
           json.loads(base64.b64decode(r['response_wire_b64']))==r['response'] for i,r in enumerate(http,1)),'RAW_HTTP')
        ck([r['service'] for r in http if r['service']=='opaque_origin'] and len(certs)==len([r for r in http if r['service']=='opaque_origin']),'PHYSICAL_ORIGIN')
        paidrows=c.execute('SELECT * FROM y_paid ORDER BY rowid').fetchall()
        ck(len(paidrows)==len(certs)==13,'PAID_COUNT')
        paidmap={r['id']:r for r in paidrows};seen_receipts=set()
        for r in paidrows:
            pf=json.loads(r['receipt_json']);orig=pf['origin_receipt'];q=json.loads(r['coord'])
            req=pf['request'];prep=pf['prepared'];response=pf['response'];wire=pf['wire_event']
            evt=c.execute('SELECT * FROM events WHERE op=? AND rid=?',('Y_PHYSICAL_ORIGIN',r['id'])).fetchone()
            ck(evt and json.loads(evt['detail'])['receipt_sha']==r['receipt_sha'] and
               json.loads(evt['detail'])['reason']==r['reason'] and
               json.loads(evt['detail'])['label']==r['label'],'PAID_EVENT_BIND')
            ck(r['epoch']==epoch and dg(pf)==r['receipt_sha'] and req['tenant_id']=='MESH_2' and
               all(req[k]==q[k] for k in (*AX,'vip')) and prep['request']==req and
               prep['opaque_payload']==q and prep['graph_sha256']==orig['graph_sha256'],'PHYSICAL_BIND')
            ck(wire in http and wire['service']=='opaque_origin' and wire['response']==response and
               orig['receipt']==response['receipt_id'] and orig['request']==req and
               orig['policy_sha256']==dg(p) and orig['final_label']==r['label']==response['result'],'PHYSICAL_RECEIPT')
            ck(orig['receipt'] not in seen_receipts and certs[orig['receipt']-1]==orig,'SOURCE_CERTIFICATE')
            seen_receipts.add(orig['receipt'])
            graph=materialize(spec,q)
            ck(graph==prep['flow_graph'] and orig['max_flow']==ek(graph),'INDEPENDENT_FLOW')
            primal(graph,orig)
            feasible=orig['max_flow']>=q['amount']
            ck(orig['flow_label']==('ALLOW' if feasible else 'DENY') and
               orig['policy_veto']==(feasible and oracle(p,q)=='DENY') and
               r['label']==('ALLOW' if feasible and oracle(p,q)=='ALLOW' else 'DENY'),'POLICY_LABEL')
        ck(seen_receipts==set(range(1,14)),'ALL_PHYSICAL_RECEIPTS')
        seed1,seed2=paidmap['Y:E1'],paidmap['Y:E2']
        ck(json.loads(seed1['coord'])==E1 and seed1['label']=='ALLOW' and
           json.loads(seed2['coord'])==E2 and seed2['label']=='DENY' and
           E1['balance']+E1['credit']-E1['amount']==E2['balance']+E2['credit']-E2['amount'],
           'SAME_SUM_DIFFERENT_RESULT')
        obs=[(json.loads(seed1['coord']),seed1['label']),(json.loads(seed2['coord']),seed2['label'])]
        ck(len(fit(old(),obs))==0,'OLD_GRAMMAR_FALSIFIED')
        family=c.execute('SELECT * FROM y_family').fetchone()
        ck(family is not None and family['old_empty']==1 and family['epoch']==epoch,'FAMILY_REVISION')
        ids=json.loads(family['paid_ids_json'])
        ck(ids[:2]==['Y:E1','Y:E2'] and ids[-2:]==['Y:VALIDATE:ALLOW','Y:VALIDATE:DENY'],'PAID_LINEAGE')
        for rid in ids[2:]:
            rr=paidmap[rid];obs.append((json.loads(rr['coord']),rr['label']))
        hs=fit(new(),obs)
        ck(hs==json.loads(family['expanded_models_json']) and len(hs)==1 and dg(hs)==family['model_sha'],
             'RECONSTRUCTED_H')
        ck(hs[0]['kind']=='REL_CREDIT' and hs[0]['q']==29 and hs[0]['t']==67 and hs[0]['b']==65,'INTERACTION_RECOVERED')
        er=c.execute('SELECT * FROM y_epoch').fetchone()
        ck(er and er['epoch']==epoch and er['revision']==17 and er['code_sha']==code_sha and er['policy_sha']==dg(p)
           and er['initial_old']==32 and er['initial_new']==128 and er['final_h']==len(hs),'EPOCH_RECORD')
        certrows=c.execute('SELECT * FROM y_cert ORDER BY rowid').fetchall()
        ck(len(certrows)==2 and all(r['status']=='REVOKED' for r in certrows),'CERT_REVOKED')
        certmap={r['id']:r for r in certrows}
        full_points=0
        for r in certrows:
            pf=json.loads(r['proof_json']);box=json.loads(r['box'])
            ck(r['id']==dg(pf) and r['epoch']==pf['epoch']==epoch and r['revision']==pf['revision']==17 and
               r['kind']==r['label'] in ('ALLOW','DENY') and pf['box']==box and pf['label']==r['label'],
               'CERT_IDENTITY')
            ck(box==(ALLOW if r['kind']=='ALLOW' else DENY) and pf['H_sha256']==dg(hs) and
               pf['G1_sha256']==dg(G1) and pf['parent_native_sha256']==PARENT_SHA and
               pf['service_sha256']==code_sha and pf['policy_sha256']==dg(p) and pf['trusted_policy']==p and
               pf['topology_sha256']==dg(spec),'CERT_BIND')
            source=paidmap[pf['source_id']];src=json.loads(source['receipt_json'])
            ck(source['reason']=='PROOF_SOURCE' and pf['source_receipt_sha']==source['receipt_sha'] and
               source['label']==r['label'],'CERT_SOURCE')
            points=list(pts(box));ck(len(points)>1,'CERT_NOT_POINT_TRIVIAL')
            for q in points:
                ck(all(G1[k][0]<=q[k]<=G1[k][1] for k in AX) and
                   all(pred(h,q)==r['label'] for h in hs) and oracle(p,q)==r['label'],'CERT_ALL_POINTS')
                if r['label']=='ALLOW':ck(ek(materialize(spec,q))>=q['amount'],'CERT_FLOW_FOR_ALL')
                full_points+=1
            if r['label']=='ALLOW':
                lower={'balance':box['balance'][0],'credit':box['credit'][0],
                       'amount':box['amount'][1],'vip':True}
                rec=src['origin_receipt'];w=pf['lower_flow_witness']
                ck(json.loads(source['coord'])==lower and w['graph']==materialize(spec,lower) and
                   w['max_flow']==rec['max_flow'] and w['edge_flows']==rec['edge_flows'] and
                   w['max_flow']>=box['amount'][1],'PHYSICAL_LOWER_ANCHOR')
            else:ck(pf['lower_flow_witness'] is None,'DENY_MUST_NOT_FORGE_FLOW')
        issued=c.execute('SELECT * FROM y_issue ORDER BY rowid').fetchall()
        ck(len(issued)==2 and {r['label'] for r in issued}=={'ALLOW','DENY'},'ISSUE_COUNT')
        previous=set()
        for tab in ('paid','effects','w_paid','w_issues','x_paid','x_issue'):
            for (raw,) in o.execute('SELECT coord FROM '+tab):previous.add(coord(json.loads(raw)))
        newstates=set()
        for r in issued:
            q=json.loads(r['coord']);cert=certmap.get(r['cert_id']);pf=json.loads(cert['proof_json']) if cert else None
            ck(pf and r['epoch']==epoch and r['revision']==17 and pf['label']==r['label'] and
               all(pf['box'][k][0]<=q[k]<=pf['box'][k][1] for k in AX) and
               all(pred(h,q)==r['label'] for h in hs),'ISSUE_CERT_SCOPE')
            ck(coord(q) not in previous and coord(q) not in newstates,'ISSUE_SEMANTIC_NOVEL')
            newstates.add(coord(q))
            evt=c.execute('SELECT seq FROM events WHERE op=? AND rid=?',('Y_CERTIFIED_ISSUE',r['id'])).fetchone()
            paid=c.execute('SELECT seq FROM events WHERE op=? AND rid=?',('Y_PHYSICAL_ORIGIN','Y:POST:'+r['id'])).fetchone()
            post=c.execute('SELECT * FROM y_post WHERE issue_id=?',(r['id'],)).fetchone()
            pr=paidmap['Y:POST:'+r['id']]
            ck(evt and paid and evt['seq']<paid['seq'] and post and post['match']==1 and
               post['label']==pr['label']==r['label'] and post['receipt_sha']==pr['receipt_sha'],
               'ISSUE_PRECEDES_PAID_POST')
            e=c.execute('SELECT * FROM effects WHERE id=?',(r['id'],)).fetchone()
            recv=c.execute('SELECT * FROM receiver WHERE id=?',(r['id'],)).fetchone()
            receipt=c.execute('SELECT * FROM delivery_receipts WHERE id=?',(r['id'],)).fetchone()
            ck(e and recv and receipt and e['status']=='ACKED' and e['ack']==1 and
               e['coord']==r['coord'] and e['label']==recv['label']==r['label'] and
               e['cert_id']==r['cert_id'] and recv['epoch']==epoch and
               receipt['sha256']==dg(json.loads(receipt['payload'])) and
               json.loads(receipt['payload'])=={'id':r['id'],'tenant':'MESH_2','epoch':epoch,
                   'revision':17,'cert_id':r['cert_id'],'coord':q,'label':r['label'],
                   'h_sha':dg(hs)},'RECEIVER_DELIVERY')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==o.execute('SELECT count(*) FROM receiver').fetchone()[0]+2,
           'ONLY_TWO_NEW_EFFECTS')
        report=json.loads((work/'REPORT_C5Y.json').read_text())
        ck(report['status']=='PASS_LOCAL_C5Y_INTERACTION_MISSPECIFICATION_AND_REPAIR' and
            report['old_H_after_equal_sum_E1E2']==0 and report['new_H_surviving']==1 and
            report['certified_semantic_novel_issues']==2 and report['post_issue_real_origin_matches']==2,
            'REPORT_SCOPE')
        c.close();o.close()
        return {'status':'PASS_INDEPENDENT_OFFLINE_C5Y','parent_native_sha256':PARENT_SHA,
              'immutable_parent_events':349,'old_H_falsified':True,'extended_H_unique':True,
              'new_physical_graph_origins':len(paidrows),'new_http_events':len(http),
              'full_certificate_points_verified':full_points,
              'semantic_novel_issued':len(issued),'matched_sum_different_label':True,
              'post_issue_matches':2,'physical_wrong_diagnostic_consumption':True,'trusted_local_source_not_arbitrary_blackbox':True}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('work','code','parent'):p.add_argument('--'+k,required=True)
    a=p.parse_args()
    print(js(audit(a.work,a.code,a.parent)))
