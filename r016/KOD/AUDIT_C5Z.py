"""Independent offline C5Z verifier.
Does NOT import RUN_C5Z, SYNTH_C5Z, LEARN_C5Y, PROVE_C5Y or SERVICE_C5Y.
It reconstructs grammar from original observations, checks fresh physical graph results
using independent Edmonds-Karp, and audits durable receiver/proof lineage.
"""
from __future__ import annotations
import argparse,ast,base64,hashlib,itertools,json,sqlite3,tempfile,zipfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from pathlib import Path
from AUDIT_C5X import ek,materialize,primal

PARENT='P1_R070C5Z_C5Y_CREDIT_INTERACTION_CAUSAL_REPAIR_R001_20261031'
PARENT_SHA='ac2f90bc408b5fd6dd753880fb79becee811de5c2f7cee0494800f27f4cbbd4e'
FIELDS=('balance','credit','amount')
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
ALLOW={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
E1={'balance':68,'credit':30,'amount':30,'vip':True}
E2={'balance':68,'credit':27,'amount':27,'vip':True}

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(o):return sha(js(o).encode())
def ck(x,tag):
    if not x:raise AssertionError('AUDIT_C5Z_'+tag)
def coord(p):return tuple(p[k] for k in FIELDS)
def sm(p):return p['balance']+p['credit']-p['amount']
def predicate(h,p):
    value=p['vip'] is True and p['balance']>=h['b'] and sm(p)>=h['t']
    if h['kind']=='SYNTH_FEATURE':value=value and p[h['axis']]>=h['q']
    elif h['kind']=='REL_CREDIT':value=value and p['credit']>=h['q']
    else:ck(h['kind']=='REL','UNKNOWN_H_KIND')
    return 'ALLOW' if value else 'DENY'
def compatible(h,observations):return all(predicate(h,p)==y for p,y in observations)
def domain(box):
    for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in FIELDS)):
        yield dict(balance=b,credit=c,amount=a,vip=True)
def agreed(hs,p):
    ck(bool(hs),'EMPTY_NOT_CERTIFICATE')
    labels={predicate(h,p) for h in hs}
    return next(iter(labels)) if len(labels)==1 else None
def old_family():
    return [dict(id=f'R_{b}_{t}',kind='REL',b=b,t=t)
            for b in range(63,67) for t in range(65,73)]
def constructed(obs):
    ck(len(obs)>=2,'OBS_COUNT')
    a,ya=obs[0];b,yb=obs[1]
    ck(a['balance']==b['balance'] and sm(a)==sm(b) and ya!=yb,'SEED_COLLISION')
    positive,negative=(a,b) if ya=='ALLOW' else (b,a)
    axes=sorted(k for k in FIELDS if positive[k]>negative[k])
    ck(axes==['amount','credit'],'CONSTRUCTED_AXES')
    allmodels=[]
    for axis in axes:
        for q in range(negative[axis]+1,positive[axis]+1):
            for bb in range(G1['balance'][0],positive['balance']+1):
                for tt in range(max(0,sm(positive)-6),sm(positive)+1):
                    h=dict(id=f'SYN_{axis}_{bb}_{tt}_{q}',kind='SYNTH_FEATURE',axis=axis,b=bb,t=tt,q=q)
                    if compatible(h,obs):allmodels.append(h)
    return sorted(allmodels,key=lambda h:h['id'])
def select(hs,observations):
    seen={coord(p) for p,_ in observations}
    best=None
    for p in domain(G1):
        if coord(p) in seen:continue
        y=sum(predicate(h,p)=='ALLOW' for h in hs);n=len(hs)-y
        if not y or not n:continue
        score=(-min(y,n),-y*n,p['amount'],-p['credit'],p['balance'])
        if best is None or score<best[0]:best=(score,p)
    return best[1] if best else None

def read_parent(parent):
    ck(sha(parent.read_bytes())==PARENT_SHA,'PARENT_ARCHIVE_PIN')
    with zipfile.ZipFile(parent) as z:
        prefix=PARENT+'/';manifest=json.loads(z.read(prefix+'MANIFEST_RESULT_SHA256.json'))
        ck(len(manifest)==256 and len(z.namelist())==257,'PARENT_MANIFEST')
        ck(set(z.namelist())=={prefix+'MANIFEST_RESULT_SHA256.json'}|{prefix+n for n in manifest},'PARENT_SCOPE')
        raw={}
        for name,rec in manifest.items():
            b=z.read(prefix+name);ck(sha(b)==rec['sha256'] and len(b)==rec['bytes'],'PARENT_MEMBER_'+name)
            raw[name]=b
        return raw

def source_policy(path):
    tree=ast.parse(Path(path).read_text());p=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='private' for t in node.targets):
            p.append(ast.literal_eval(node.value))
    ck(len(p)==1 and p[0].get('fixture_id')=='C5Y_CREDIT_INTERACTION','POLICY_AST')
    return p[0]
def reference_label(p,q):
    ok=q['vip'] and q['balance']>=p['balance_floor'] and sm(q)>=p['combined_floor'] and q['credit']>=p['credit_floor']
    return 'ALLOW' if ok else 'DENY'

def audit(work,code,parent):
    work=Path(work);code=Path(code);parent=Path(parent)
    saved=read_parent(parent)
    for path,b in saved.items():
        if path.startswith('KOD/'):
            ck((code/path[4:]).read_bytes()==b,'PARENT_CODE_PIN_'+path)
    policy=source_policy(code/'SERVICE_C5Y.py')
    proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
    spec=proto['profile_definitions']['MESH_2']
    ck((code/'SERVICE_C5Y.py').read_bytes()==saved['KOD/SERVICE_C5Y.py'],'SERVICE_UNCHANGED')
    root=work/'SYNTH_SESSION';ready=json.loads((root/'READY.json').read_text());end=json.loads((root/'END.json').read_text())
    code_sha=sha((code/'SERVICE_C5Y.py').read_bytes());epoch=dg({'nonce':ready['session_nonce'],'code':code_sha,'mode':'CREDIT_INTERACTION'})
    ck(ready['service_pid']==end['service_pid'] and ready['service_sha256']==end['code_sha']==code_sha and
       ready['trust']=='LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION' and end['exit']==0 and
       end['epoch']==epoch,'PINNED_PROCESS')
    rawhttp=[json.loads(s) for s in (root/'HTTP.jsonl').read_text().splitlines()]
    origs=[json.loads(s) for s in (root/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
    ck(len(rawhttp)==end['events'] and all(r['seq']==i and r['request_sha']==dg(r['payload'])
       and r['response_sha']==dg(r['response']) and json.loads(base64.b64decode(r['response_wire_b64']))==r['response']
       for i,r in enumerate(rawhttp,1)),'RAW_HTTP')
    ck(len(origs)==len([x for x in rawhttp if x['service']=='opaque_origin'])==16,'HTTP_ORIGIN_COUNT')
    with tempfile.TemporaryDirectory(prefix='C5Z_INDEPENDENT_') as t:
        p=Path(t)/'parent.sqlite';p.write_bytes(saved['WYNIKI/WORK/LIVE.sqlite'])
        old=sqlite3.connect(p);old.row_factory=sqlite3.Row
        c=sqlite3.connect(work/'LIVE.sqlite');c.row_factory=sqlite3.Row
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE')
        original_events=[tuple(r) for r in old.execute('SELECT * FROM events ORDER BY seq')]
        present_events=[tuple(r) for r in c.execute('SELECT * FROM events ORDER BY seq LIMIT ?', (len(original_events),))]
        ck(len(original_events)==380 and original_events==present_events,'IMMUTABLE_HISTORY')
        for tab in ('paid','observations','diagnostic','repairs','checkpoints','certificates','graph_proofs','preparations',
                    'family_versions','children','child_certificates','selections','recovery_proposals','recovery_bindings',
                    'w_root','w_cert','w_paid','w_issues','w_audits','w_episodes','w_recoveries','x_episode','x_paid',
                    'x_family','x_cert','x_issue','x_post','x_guard','y_paid','y_family','y_epoch','y_cert','y_issue','y_post'):
            ck([tuple(row) for row in old.execute('SELECT * FROM '+tab)]==
               [tuple(row) for row in c.execute('SELECT * FROM '+tab)],'HISTORICAL_'+tab)
        for tab in ('effects','receiver','effect_kinds','delivery_receipts'):
            historic=[tuple(row) for row in old.execute('SELECT * FROM '+tab)]
            ck(historic==[tuple(row) for row in c.execute('SELECT * FROM '+tab+' ORDER BY rowid LIMIT ?', (len(historic),))],
               'HISTORICAL_EFFECT_'+tab)
        ck([tuple(r) for r in old.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==
           [tuple(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")],'CONTROL_TENANT')
        fence=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(fence['status']=='OFF' and fence['revision']==18 and fence['epoch']==epoch,'FINAL_FENCE')
        historical_coords=set()
        for table in ('paid','w_paid','x_paid','y_paid','w_issues','x_issue','y_issue'):
            for (cell,) in old.execute('SELECT coord FROM '+table):historical_coords.add(coord(json.loads(cell)))
        diag=sqlite3.connect(work/'SYNTH_WRONG_RECEIVER.sqlite')
        ck(diag.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DIAG_SQLITE')
        rows=diag.execute('SELECT * FROM wrong').fetchall()
        ck(len(rows)==1 and rows[0]==('Z:E2_WRONG',js(E2),'ALLOW','DENY'),'PHYSICAL_DIAGNOSTIC_WRONG')
        diag.close()
        seqbad=c.execute("SELECT seq FROM events WHERE op='Z_WRONG_DIAGNOSTIC_CONSUMED'").fetchone()
        seqe2=c.execute("SELECT seq FROM events WHERE op='Z_PHYSICAL_ORIGIN' AND rid='Z:E2'").fetchone()
        ck(seqbad is not None and seqe2 is not None and seqbad['seq']<seqe2['seq'],'DIAGNOSTIC_PRECEDES_REFERENCE')
        paidrows=c.execute('SELECT * FROM z_paid ORDER BY rowid').fetchall()
        ck(len(paidrows)==16,'PAID_COUNT')
        paid={r['id']:r for r in paidrows}
        physical_seen=set()
        for row in paidrows:
            q=json.loads(row['coord']);proof=json.loads(row['receipt_json']);rec=proof['origin_receipt'];req=proof['request']
            pr=proof['prepared'];wire=proof['wire_event'];response=proof['response']
            ck(row['epoch']==epoch and dg(proof)==row['receipt_sha'] and req['tenant_id']=='MESH_2'
               and pr['request']==req and pr['opaque_payload']==q and pr['graph_sha256']==rec['graph_sha256']
               and all(req[k]==q[k] for k in (*FIELDS,'vip')),'PAID_BIND')
            e=c.execute("SELECT * FROM events WHERE op='Z_PHYSICAL_ORIGIN' AND rid=?",(row['id'],)).fetchone()
            ck(e is not None and all(json.loads(e['detail']).get(k)==v for k,v in {'reason':row['reason'],'label':row['label'],'receipt_sha':row['receipt_sha']}.items()),'PAID_EVENT')
            ck(wire in rawhttp and wire['service']=='opaque_origin' and wire['response']==response
               and rec['receipt']==response['receipt_id'] and rec['request']==req
               and rec['final_label']==response['result']==row['label']
               and rec['policy_sha256']==dg(policy),'WIRE_RECEIPT')
            ck(rec['receipt'] not in physical_seen and origs[rec['receipt']-1]==rec,'ORIGIN_RECEIPT_UNIQUE')
            physical_seen.add(rec['receipt'])
            g=materialize(spec,q)
            ck(g==pr['flow_graph'] and rec['max_flow']==ek(g),'GRAPH_INDEPENDENT_EK')
            primal(g,rec)
            y='ALLOW' if (rec['max_flow']>=q['amount'] and reference_label(policy,q)=='ALLOW') else 'DENY'
            ck(y==row['label'],'TRUE_ORIGIN_LABEL')
        ck(physical_seen==set(range(1,17)),'RECEIPT_COMPLETE')
        # Independently reconstruct observations and dynamically created grammar.
        seeds=[(E1,paid['Z:E1']['label']),(E2,paid['Z:E2']['label'])]
        ck(seeds[0][1]=='ALLOW' and seeds[1][1]=='DENY','E1_E2_OPPOSED')
        ck(not any(compatible(h,seeds) for h in old_family()),'OLD_LANGUAGE_FALSIFIED')
        family=c.execute('SELECT * FROM z_family').fetchone();ck(family is not None,'FAMILY')
        ck(json.loads(family['initial_models'])==old_family(),'INITIAL_MODELS')
        current=constructed(seeds)
        ck(current==json.loads(family['created_models']) and len(current)==252,'GENERATED_MODELS')
        deriv=json.loads(family['derivation'])
        ck(deriv['axes']==['amount','credit'] and deriv['candidates']==252 and
           deriv['source']=='COUNTEREXAMPLE_DIFF_AND_OPERATOR_COMPOSITION','DERIVATION')
        obs=seeds[:]
        for i in range(8):
            q=select(current,obs)
            r=paid[f'Z:PROBE:{i}']
            ck(q==json.loads(r['coord']) and r['reason']=='ADAPTIVE_DISCRIMINATOR','PROBE_CHOICE_'+str(i))
            obs.append((q,r['label']))
            current=[h for h in current if compatible(h,obs)]
            ck(current,'NONEMPTY_AFTER_PROBE')
        ck(select(current,obs) is None and len(current)==1,'FINAL_EXHAUSTIVE_SPLIT')
        ck(current==json.loads(family['surviving_models']) and dg(current)==family['sha'],'RECONSTRUCTED_SYNTHESIS')
        terminal=current[0]
        ck(terminal=={'id':'SYN_credit_65_67_29','kind':'SYNTH_FEATURE','axis':'credit','b':65,'t':67,'q':29},
           'FINAL_RELATION')
        norm=[{'id':'C_65_67_29','kind':'REL_CREDIT','b':65,'t':67,'q':29}]
        ck(json.loads(family['normal_models'])==norm,'LEGACY_OPERATOR_ADAPTER')
        validation=[];seen={coord(p) for p,_ in obs}
        for label_ in ('ALLOW','DENY'):
            p=next((p for p in domain(G1) if coord(p) not in seen
                    and predicate(terminal,p)==label_ and coord(p) not in historical_coords),None)
            r=paid['Z:VALIDATE:'+label_]
            ck(r['reason']=='PROSPECTIVE_VALIDATION' and json.loads(r['coord'])==p and
               r['label']==label_,'PRESPECIFIED_VALIDATION')
            seen.add(coord(p));validation.append(r['id'])
        expected_ids=['Z:E1','Z:E2']+[f'Z:PROBE:{i}' for i in range(8)]+validation
        ck(json.loads(family['observations'])==expected_ids,'LEARNING_EVIDENCE_IDS')
        ze=c.execute('SELECT * FROM z_epoch').fetchone()
        ck(ze['epoch']==epoch and ze['service_sha']==code_sha and ze['revision']==18
           and ze['old_count']==32 and ze['generated_count']==252 and ze['final_count']==1
           and ze['creation_reason']=='PAID_CONTRAST_NOT_POLICY_CODE','EPOCH_RECORD')
        ck(c.execute("SELECT count(*) FROM events WHERE op='Z_GRAMMAR_CREATED'").fetchone()[0]==1
           and c.execute("SELECT count(*) FROM events WHERE op='Z_REPAIR_ACTIVATED'").fetchone()[0]==1,'ACTIVATION')
        certrows=c.execute('SELECT * FROM z_cert').fetchall()
        ck(len(certrows)==2 and all(r['status']=='REVOKED' for r in certrows),'CERT_FINAL_REVOKED')
        certs={r['id']:r for r in certrows};full_scope=0
        for cert in certrows:
            pf=json.loads(cert['proof_json']);box=json.loads(cert['box']);lab=cert['label']
            ck(cert['id']==dg(pf) and cert['revision']==18 and cert['epoch']==epoch and
               lab==cert['kind'] in ('ALLOW','DENY') and box==(ALLOW if lab=='ALLOW' else DENY),
               'CERT_SHA_AND_SCOPE')
            ck(pf['epoch']==epoch and pf['revision']==18 and pf['G1_sha256']==dg(G1)
               and pf['parent_native_sha256']==PARENT_SHA and pf['H_sha256']==dg(norm)
               and pf['H_count']==1 and pf['service_sha256']==code_sha and
               pf['policy_sha256']==dg(policy) and pf['trusted_policy']==policy and
               pf['source_id']=='Z:ANCHOR:'+lab and pf['source_receipt_sha']==paid[pf['source_id']]['receipt_sha'],
               'CERT_FULL_BIND')
            pts=list(domain(box));full_scope+=len(pts)
            ck(all(reference_label(policy,q)==lab and predicate(terminal,q)==lab for q in pts),'CERT_UNIFORM')
            for q in pts:ck(all(G1[k][0]<=q[k]<=G1[k][1] for k in FIELDS),'CERT_WITHIN_G1')
            src=paid['Z:ANCHOR:'+lab]
            ck(json.loads(src['coord']) in pts and src['label']==lab,'CERT_PHYSICAL_SOURCE')
            if lab=='ALLOW':
                lower=dict(balance=box['balance'][0],credit=box['credit'][0],amount=box['amount'][1],vip=True)
                ck(json.loads(src['coord'])==lower and pf['lower_flow_witness'] is not None,'ALLOW_FLOW_ANCHOR')
                ck(pf['lower_flow_witness']['max_flow']>=box['amount'][1],'ALLOW_MAXFLOW_BOUND')
            else:ck(pf['lower_flow_witness'] is None,'DENY_NO_FLOW_WITNESS')
        issues=c.execute('SELECT * FROM z_issue').fetchall()
        ck(len(issues)==2,'ISSUE_COUNT')
        historic_count=old.execute('SELECT count(*) FROM receiver').fetchone()[0]
        for row in issues:
            rid=row['id'];q=json.loads(row['coord']);cert=certs[row['cert_id']];pf=json.loads(cert['proof_json'])
            ck(row['revision']==18 and row['epoch']==epoch and row['label']==pf['label']
               and all(q[k]>=pf['box'][k][0] and q[k]<=pf['box'][k][1] for k in FIELDS), 'ISSUE_CERT_SCOPE')
            ck(coord(q) not in historical_coords and coord(q) not in {coord(json.loads(x['coord'])) for x in paidrows if x['reason'] in ('E1_PHYSICAL_SOURCE','E2_REFERENCE','ADAPTIVE_DISCRIMINATOR','PROSPECTIVE_VALIDATION','RANGE_ANCHOR')},'ISSUE_SEMANTIC_NOVELTY')
            e=c.execute('SELECT * FROM effects WHERE id=?',(rid,)).fetchone()
            receiver=c.execute('SELECT * FROM receiver WHERE id=?',(rid,)).fetchone()
            post=c.execute('SELECT * FROM z_post WHERE issue_id=?',(rid,)).fetchone()
            ck(e is not None and receiver is not None and post is not None
               and e['epoch']==epoch and e['revision']==18 and e['cert_id']==row['cert_id']
               and e['label']==receiver['label']==row['label'] and e['status']=='ACKED' and e['ack']==1
               and receiver['epoch']==epoch and e['coord']==row['coord']
               and post['label']==row['label'] and post['match']==1 and post['epoch']==epoch
               and post['receipt_sha']==paid[post['id']]['receipt_sha'], 'DURABLE_AND_POST')
            events=c.execute('SELECT seq,op FROM events WHERE rid=? AND op IN (\'Z_CERTIFIED_ISSUE\',\'Z_POST_MATCH\') ORDER BY seq',(rid,)).fetchall()
            ck(len(events)==2 and [x['op'] for x in events]==['Z_CERTIFIED_ISSUE','Z_POST_MATCH'],'ISSUE_BEFORE_CHECK')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==historic_count+2,'RECEIVER_EFFECT_COUNT')
        ck(c.execute('SELECT count(*) FROM z_post').fetchone()[0]==2,'POST_COUNT')
        report=json.loads((work/'REPORT_C5Z.json').read_text())
        ck(report['status']=='PASS_LOCAL_C5Z_COUNTEREXAMPLE_CONSTRUCTIVE_GRAMMAR'
           and report['initial_family']==32 and report['generated_models']==252
           and report['adaptive_models']==[252,126,63,33,16,8,4,2,1]
           and report['terminal_model']==terminal and report['real_http_origins']==16
           and report['original_events']==len(original_events),'RUN_REPORT')
        old.close();c.close()
    result={'status':'PASS_INDEPENDENT_OFFLINE_C5Z','parent_sha256':PARENT_SHA,
            'historical_prefix_events':380,'new_http_events':len(rawhttp),'physical_native_graph_origins':16,
            'new_operator_features':['amount','credit'],'generated_candidates':252,
            'paid_discriminators':8,'survivors':1,'certified_semantic_novel_issues':2,
            'full_box_points_verified':full_scope,'post_issue_paid_matches':2,
            'trust_limit':'LOCAL_PINNED_GRAPH_AND_PRIVATE_POLICY_FOR_CERTIFICATION_NOT_ARBITRARY_BLACKBOX'}
    print(js(result),flush=True);return result

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('work','code','parent'):parser.add_argument('--'+field,required=True)
    args=parser.parse_args();audit(args.work,args.code,args.parent)
