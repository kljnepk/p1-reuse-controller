"""Independent bounded C5U verifier: no imports of learner, runner, family or gate.
Original history is byte-bound to the native C5T archive. New graph answers use
retained independent Edmonds--Karp verification, not the issuer's Dinitz solver.
"""
from __future__ import annotations
import argparse,copy,hashlib,itertools,json,sqlite3,sys,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_WIRE_C5U import audit_graph,G1,AX
from AUDIT_C5T import check as audit_parent,math_check
PARENT='P1_R070C5U_C5T_LIVE_EMPTY_FAMILY_R001_20261029'
PIN='395135373f2e3284b0037d58dd060d16bdd39f0b54cb04947ac223f1e46c326f'
EXPECTED_PLAN={
 'id':'MIDPOINT_ONCE_AFTER_EMPTY_V1','operation':'INSERT_INTEGER_MIDPOINT_IN_EVERY_COMBINED_THRESHOLD_GAP',
 'rounds':1,'max_hypotheses':64,'preserve_other_grammar_fields':True,'keep_all_observations':True,
 'require_two_fresh_validation_labels':['ALLOW','DENY'],'require_independent_range_proofs':True,
 'no_automatic_second_round':True,'scope':'BOUNDED_PREDECLARED_LANGUAGE_REFINEMENT_NOT_OPEN_ENDED_SYNTHESIS'}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(v,why):
    if not v:raise AssertionError('AUDIT_C5U_'+why)
def load(p):return json.loads(Path(p).read_text())
def rows(db):
    c=sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True);c.row_factory=sqlite3.Row
    ck(c.execute('pragma integrity_check').fetchone()[0]=='ok','SQLITE')
    ns=[x[0] for x in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name")]
    d={n:[dict(r) for r in c.execute('select * from "'+n+'" order by rowid')] for n in ns};c.close();return d

def grammar_from_declared(spec):
    fine={k:copy.deepcopy(spec[k]) for k in ('balance_thresholds','combined_thresholds','balance_only_thresholds','sum_only_thresholds')}
    old=spec['combined_thresholds'];insert=[]
    for i in range(len(old)-1):
        if old[i+1]-old[i]>1:insert.append((old[i+1]+old[i])//2)
    fine['combined_thresholds']=sorted(set(old+insert))
    fine.update(id=EXPECTED_PLAN['id'],parent_spec_sha256=dg(spec),plan_sha256=dg(EXPECTED_PLAN))
    return fine

def models(spec):
    out=[]
    for b in spec['balance_thresholds']:
        for t in spec['combined_thresholds']:out.append({'id':'R_%02d_%02d'%(b,t),'kind':'REL','b':b,'t':t})
    for b in spec['balance_only_thresholds']:out.append({'id':'B_%02d'%b,'kind':'BAL','b':b})
    for t in spec['sum_only_thresholds']:out.append({'id':'S_%02d'%t,'kind':'SUM','t':t})
    return out

def hp(h,q):
    ok=q['vip']
    if 'b' in h:ok=ok and q['balance']>=h['b']
    if 't' in h:ok=ok and q['balance']+q['credit']-q['amount']>=h['t']
    return 'ALLOW' if ok else 'DENY'
def fitted(hs,ps):return sorted([h for h in hs if all(hp(h,json.loads(p['coord']))==p['label'] for p in ps)],key=lambda h:h['id'])
def pick_validation(hs,paid,anchor):
    seen={dg(json.loads(p['coord'])) for p in paid};answers={}
    for b in range(G1['balance'][0],G1['balance'][1]+1):
        for c in range(G1['credit'][0],G1['credit'][1]+1):
            for a in range(G1['amount'][0],G1['amount'][1]+1):
                q={'balance':b,'credit':c,'amount':a,'vip':True}
                if dg(q) in seen:continue
                labels={hp(h,q) for h in hs}
                if len(labels)!=1:continue
                label=next(iter(labels));m=[]
                for h in hs:
                    differences=[]
                    if 'b' in h:differences.append(b-h['b'])
                    if 't' in h:differences.append(b+c-a-h['t'])
                    m.append(abs(min(differences)))
                key=(sum(m),abs(b-anchor['balance'])+abs(c-anchor['credit'])+abs(a-anchor['amount']),b,c,a)
                if label not in answers or key<answers[label][0]:answers[label]=(key,q)
    ck(set(answers)=={'ALLOW','DENY'},'TWO_VALIDATION_CANDIDATES')
    return {label:answers[label][1] for label in ('ALLOW','DENY')}

def check(work,code,parent,parent_s,parent_h,parent_o,deep=True):
    work=Path(work);code=Path(code);base=work/'BASELINE'
    ck(sha(Path(parent).read_bytes())==PIN,'PARENT_PIN')
    dep=load(code/'DEPENDENCIES_C5U.json');ck(dep['parent_id']==PARENT and dep['parent_sha256']==PIN and len(dep['files'])==130,'SOURCE_SCOPE')
    with zipfile.ZipFile(parent) as z:
        ck(z.testzip() is None,'PARENT_CRC');man=json.loads(z.read(PARENT+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(man)==169 and set(z.namelist())=={PARENT+'/'+n for n in man}|{PARENT+'/MANIFEST_RESULT_SHA256.json'},'PARENT_MANIFEST_SCOPE')
        baseline_names=set()
        for name,v in man.items():
            raw=z.read(PARENT+'/'+name);ck(len(raw)==v['bytes'] and sha(raw)==v['sha256'],'PARENT_MEMBER')
            if name.startswith('WYNIKI/WORK/'):
                rel=name[len('WYNIKI/WORK/'):];baseline_names.add(rel);ck((base/rel).read_bytes()==raw,'BASELINE_BYTE_PRESERVATION_'+rel)
        ck({p.relative_to(base).as_posix() for p in base.rglob('*') if p.is_file()}==baseline_names,'BASELINE_FILE_SCOPE')
        for name,h in dep['files'].items():
            ck(sha((code/name).read_bytes())==h and (code/name).read_bytes()==z.read(PARENT+'/KOD/'+name),'SOURCE_BYTES_'+name)
    if deep:
        original=audit_parent(base,code,parent_s,parent_h,parent_o)
        ck(original['live_empty_family'] and original['no_certified_delivery_after_empty'],'PARENT_SEMANTICS')
    old=rows(base/'LIVE.sqlite');data=rows(work/'LIVE.sqlite')
    ck(set(data)==set(old)|{'recovery_proposals','recovery_bindings'},'TABLE_SCOPE')
    for name,values in old.items():
        if name=='fences':continue
        ck(data[name][:len(values)]==values,'HISTORY_UNCHANGED_'+name)
    oldf={r['tenant']:r for r in old['fences']};fences={r['tenant']:r for r in data['fences']}
    ck(fences['MESH_1']==oldf['MESH_1'],'OTHER_TENANT_UNCHANGED')
    ck(oldf['MESH_2']['status']=='OFF_EMPTY_H' and oldf['MESH_2']['revision']==6,'BASELINE_EMPTY')
    new={n:data[n][len(old.get(n,[])):] for n in data}
    expected_counts={'fences':0,'hypotheses':0,'checkpoints':3,'paid':10,'observations':0,'diagnostic':0,'repairs':0,
       'certificates':2,'effects':2,'receiver':2,'events':55,'graph_proofs':2,'preparations':2,'family_versions':1,
       'children':2,'child_certificates':2,'effect_kinds':2,'selections':2,'delivery_receipts':2,'recovery_proposals':1,'recovery_bindings':1}
    ck({n:len(rs) for n,rs in new.items()}==expected_counts,'DELTA_TABLE_SCOPE')
    evs=[dict(r,d=json.loads(r['detail'])) for r in new['events']]
    ck([r['seq'] for r in data['events']]==list(range(1,len(data['events'])+1)),'EVENT_SEQUENCE')
    def one(op,rid=None):
        matches=[r for r in evs if r['op']==op and (rid is None or r['rid']==rid)]
        ck(len(matches)==1,'EVENT_'+op+'_'+str(rid));return matches[0]
    wire=audit_graph(work,code,parent_h,parent_o,finite=deep)
    epoch=wire['epochs'][0];ck(epoch!=oldf['MESH_2']['epoch'],'NEW_EPOCH_NOT_SELF_ATTESTED_OLD')
    ck(wire['counts']['native_graph_origin']==12 and wire['counts']['original_http_events']==50,'NEW_WIRE_COUNTS')
    paid={r['id']:r for r in data['paid']};np={r['id']:r for r in new['paid']}
    payevents={r['rid']:r for r in evs if r['op']=='PAID_ORIGIN'}
    ck(set(payevents)==set(np),'PAID_EVENT_SCOPE')
    for rid,p in np.items():
        ck((epoch,rid) in wire['calls'],'PHYSICAL_ORIGIN_REQUIRED')
        call=wire['calls'][(epoch,rid)]
        ck(json.loads(p['receipt'])=={'request':call['request'],'response':call['response']},'PAID_SIGNED_BIND')
        rr=call['response'];ck(p['epoch']==epoch and json.loads(p['coord'])==rr['coord'] and p['label']==rr['label'],'PAID_LABEL_AND_COORD')
        ck(payevents[rid]['d']=={'coord':rr['coord'],'label':rr['label'],'mode':rr['mode']},'PAID_EVENT_CONTENT')
    ck(set(np)=={'U:SOURCE_ALLOW','U:SOURCE_DENY','U:VALIDATE_ALLOW','U:VALIDATE_DENY',
         'U:BOUND:ALLOW:LO','U:BOUND:ALLOW:HI','U:BOUND:DENY:LO','U:BOUND:DENY:HI','U:POST_ALLOW','U:POST_DENY'},'PAID_IDS')
    for r in new['checkpoints']:
        ck(json.loads(r['response'])=={k:wire['cps'][(epoch,r['id'])][k] for k in ('request','response')}
           and r['epoch']==epoch,'CHECKPOINT_ROW_BIND')
    for r in new['selections']:
        item=wire['selections'][(epoch,r['id'])]
        ck(json.loads(r['request'])==item['request'] and json.loads(r['response'])==item['response'] and
           dg(item['response'])==r['response_sha'] and r['epoch']==epoch,'SELECTION_ROW_BIND')
    plan=load(code/'REFINEMENT_POLICY_C5U.json');ck(plan==EXPECTED_PLAN,'PREDECLARED_PLAN')
    coarse=load(code/'HYPOTHESIS_SPEC_C5T.json');fine=grammar_from_declared(coarse)
    hs=fitted(models(fine),old['paid'])
    ck(fitted(models(coarse),old['paid'])==[] and fitted(models(coarse),data['paid'])==[],'OLD_NEGATIVE_RESULT_RETAINED')
    ck(len(models(coarse))==23 and len(models(fine))==38 and len(hs)==1,'BOUNDED_REFINEMENT_COUNTS')
    ck(not {h['id'] for h in hs}&{h['id'] for h in models(coarse)},'NO_FALSIFIED_H_REINTRODUCTION')
    anchor=json.loads(paid['E1_SOURCE']['coord']);validation=pick_validation(hs,old['paid'],anchor)
    proposal={'parent_native_sha256':PIN,'parent_id':oldf['MESH_2']['repair_sha'],'plan':plan,'grammar':fine,
       'models':hs,'evidence':[r['id'] for r in old['paid']],'validation_points':validation,'baseline_event_max':len(old['events'])}
    pr=new['recovery_proposals'][0]
    ck(pr=={'id':'U:PROPOSAL','proposal_json':js(proposal),'proposal_sha':dg(proposal)} and load(work/'PROPOSAL.json')==proposal,'PROPOSAL_FULL_EVIDENCE')
    pf=one('U_PLAN_FROZEN','U:PROPOSAL');ck(pf['d']==proposal and pf['seq']<min(r['seq'] for r in payevents.values()),'PROSPECTIVE_LANGUAGE_AND_POINTS')
    opening=one('U_EPOCH_OPEN_OFF',epoch)
    ck(opening['d']=={'old_epoch':oldf['MESH_2']['epoch'],'revision':7,'program_sha':wire['binding'],
       'worker_sha':sha((code/'WORKER_C5R.py').read_bytes()),'parent_id':proposal['parent_id']},'EPOCH_OFF_BINDING')
    for label in ('ALLOW','DENY'):
        p=np['U:VALIDATE_'+label]
        ck(p['kind']=='SELECT_RESUME' and json.loads(p['coord'])==validation[label] and p['label']==label and
           all(hp(h,validation[label])==label for h in hs),'VALIDATION_REAL_LABEL_AND_POINT')
    vcontent={label:{'id':'U:VALIDATE_'+label,'coord':validation[label],
        'receipt_sha':dg(json.loads(np['U:VALIDATE_'+label]['receipt']))} for label in ('ALLOW','DENY')}
    b=new['recovery_bindings'][0];ver=new['family_versions'][0];pub=one('S_FAMILY_PUBLISHED',ver['id'])
    evidence=[p['id'] for p in data['paid'] if p['id'] not in ('U:POST_ALLOW','U:POST_DENY')]
    obj={'epoch':epoch,'revision':8,'h_sha':dg(hs),'models':hs,'g1':G1,
         'sources':{'ALLOW':'U:SOURCE_ALLOW','DENY':'U:SOURCE_DENY'},'evidence':evidence,
         'parent_id':proposal['parent_id'],'language_sha':dg(fine),'validation_sha':dg(vcontent)}
    ck(fitted(models(fine),[paid[rid] for rid in evidence])==hs,'REFINED_ALL_CURRENT_EVIDENCE')
    ck(ver=={'id':dg(obj),'epoch':epoch,'revision':8,'h_sha':dg(hs),'models':js(hs),'g1':js(G1),
       'sources':js(obj['sources']),'evidence':js(evidence),'parent_id':proposal['parent_id'],'status':'REVOKED'},'RECOVERED_VERSION_AND_PARENT')
    ck(b=={'family_id':ver['id'],'language_sha':dg(fine),'validation_sha':dg(vcontent),'validation_json':js(vcontent),
           'proposal_sha':dg(proposal)},'RECOVERY_BINDING')
    ck(pub['d']['object']==obj and pub['d']['state']=='ACTIVE','PUBLISH_OBJECT')
    ck(max(payevents[x]['seq'] for x in evidence if x in np)<one('S_OLD_CHILDREN_OFF',ver['id'])['seq']<pub['seq'],'EVIDENCE_BEFORE_ATOMIC_PUBLISH')
    ck(one('S_OLD_CHILDREN_OFF',ver['id'])['d']=={'from_revision':7,'to_revision':8},'NO_SILENT_REVISION_RESET')
    cs={r['id']:r for r in new['certificates']};children={r['id']:r for r in new['children']}
    graphs={r['cert_id']:r for r in new['graph_proofs']};links={r['cert_id']:r['child_id'] for r in new['child_certificates']}
    mathpoints=0
    for cid,cert in cs.items():
        label=cert['label'];ch=children[links[cid]];sid='U:SOURCE_'+label;ss=dg(json.loads(paid[sid]['receipt']))
        condition={'op':'AND','g1':G1,'all_predictions_equal':label,'models':hs}
        co={'family_id':ver['id'],'epoch':epoch,'revision':8,'label':label,'condition':condition,'source_id':sid,'source_sha':ss}
        ck(ch=={'id':dg(co),'family_id':ver['id'],'epoch':epoch,'revision':8,'label':label,'condition':js(condition),
                'source_id':sid,'source_sha':ss,'status':'REVOKED'},'CHILD_CONJUNCTION_AND_SOURCE')
        gr=graphs[cid];m=json.loads(gr['proof_json']);mathpoints+=math_check(m,wire['protocol'],wire['binding'],deep)
        ck(gr['proof_sha']==dg(m) and gr['source_id']==sid and gr['source_receipt_sha']==ss and m['label']==label,'GRAPH_PROOF_BIND')
        ck(cert['lo']=='U:BOUND:'+label+':LO' and cert['hi']=='U:BOUND:'+label+':HI','FRESH_PROOF_ENDPOINTS')
        for rid in (sid,cert['lo'],cert['hi']):ck(paid[rid]['epoch']==epoch and paid[rid]['label']==label,'FRESH_SOURCE_ENDPOINT_LABEL')
        if label=='ALLOW':
            rr=json.loads(paid[cert['lo']]['receipt'])['response']
            ck(m['lower_graph']==rr['prepared']['flow_graph'] and m['edge_flows']==rr['origin_receipt']['edge_flows'] and m['flow_value']==rr['origin_receipt']['max_flow'],'PROOF_FROM_PHYSICAL_FLOW')
        else:
            ck(m['anchor_role']=='PAID_CONSENSUS_CHECKS_NOT_EXTREMA' and m['paid_anchors']==[json.loads(paid[p]['coord']) for p in (cert['lo'],cert['hi'])],'DENY_PROOF_ANCHORS')
        claim={'child_id':ch['id'],'family_id':ver['id'],'tenant':'MESH_2','epoch':epoch,'revision':8,'label':label,
             'box':m['box'],'lo':cert['lo'],'hi':cert['hi'],'h_sha':dg(hs),'worker_sha':sha((code/'WORKER_C5R.py').read_bytes()),
             'program_sha':wire['binding'],'graph_proof_sha':dg(m),'source_id':sid,'source_receipt_sha':ss,'g1_sha':dg(G1),
             'language_sha':dg(fine),'validation_sha':dg(vcontent)}
        ck(cid==dg(claim) and cert=={'id':cid,'tenant':'MESH_2','epoch':epoch,'revision':8,'label':label,
          'box':js(m['box']),'lo':claim['lo'],'hi':claim['hi'],'h_sha':dg(hs),'repair_sha':ver['id'],
          'worker_sha':claim['worker_sha'],'program_sha':claim['program_sha'],'status':'REVOKED'},'CERTIFICATE_CONTENT')
        ce=one('S_CHILD_ON',ch['id']);ck(ce['d']=={'family_id':ver['id'],'certificate':cid,'claim':claim} and ce['seq']<pub['seq'],'CHILD_PUBLICATION_ORDER')
    ck(pub['d']['children']=={cert['label']:cid for cid,cert in cs.items()},'CHILD_SET')
    committed=one('U_RECOVERY_COMMITTED',ver['id'])
    ck(committed['d']=={'grammar_sha':dg(fine),'models':hs,'validation_ids':{l:'U:VALIDATE_'+l for l in ('ALLOW','DENY')},'proofs':pub['d']['children']},'RECOVERY_EVENT')
    ck(pub['seq']<committed['seq'],'RECOVERY_COMMIT_ORDER')
    reasons={'MISSING_VALIDATION':'TWO_FRESH_VALIDATIONS_REQUIRED','MISSING_PROOF':'TWO_RANGE_PROOFS_REQUIRED',
             'STALE_EVIDENCE':'ALL_CURRENT_EVIDENCE_REQUIRED','STALE_REVISION':'REVISION_CAS','EMPTY_CANDIDATE':'EXACT_ELIMINATION'}
    for name,reason in reasons.items():
        r=one('U_RECOVERY_REJECTED',name);ck(r['d']['reason']=='FAMILY_C5U_'+reason and r['seq']<pub['seq'],'INVALID_RECOVERY_REJECTED')
        # Reconstruct the exact SQL-visible state before the rejected transition.
        state=copy.deepcopy(data)
        for table in ('family_versions','children','certificates','graph_proofs','child_certificates','effects','receiver','delivery_receipts','effect_kinds','preparations'):
            state[table]=copy.deepcopy(old[table])
        state['recovery_bindings']=[];state['events']=[x for x in data['events'] if x['seq']<r['seq']]
        state['paid']=[x for x in data['paid'] if x['id'] not in ('U:POST_ALLOW','U:POST_DENY')]
        state['fences']=copy.deepcopy(old['fences'])
        for f in state['fences']:
            if f['tenant']=='MESH_2':f.update(epoch=epoch,revision=7,worker_sha=sha((code/'WORKER_C5R.py').read_bytes()),program_sha=wire['binding'])
        expected_digest=dg({n:[list(x.values()) for x in rs] for n,rs in state.items()})
        ck(r['d']['state_sha256']==expected_digest,'REJECTED_STATE_ROLLBACK_HASH')
    for rid,reason in (('U:BEFORE_VALIDATION','FENCE_OFF'),('U:AFTER_VALIDATION_NO_CERT','FENCE_OFF'),
                       ('U:OLD_CERT_AFTER_RECOVERY','OLD_CHILD_CERTIFICATE'),('U:AFTER_END','FENCE_OFF')):
        ck(one('S_ISSUE_DENIED',rid)['d']['reason']==reason,'GATE_DENIAL_'+rid)
    ck(one('S_ISSUE_DENIED','U:BEFORE_VALIDATION')['seq']<min(payevents['U:VALIDATE_'+l]['seq'] for l in validation),'NO_ISSUE_FROM_FIT')
    ck(max(payevents['U:VALIDATE_'+l]['seq'] for l in validation)<one('S_ISSUE_DENIED','U:AFTER_VALIDATION_NO_CERT')['seq']<pub['seq'],'NO_ISSUE_FROM_VALIDATION')
    prior={tuple(q) for q in load(base/'PRIOR_SEMANTIC_STATES.json')['points']}
    effects={r['id']:r for r in new['effects']};recv={r['id']:r for r in new['receiver']};delivery={r['id']:r for r in new['delivery_receipts']}
    prep={r['id']:r for r in new['preparations']};kinds={r['id']:r for r in new['effect_kinds']}
    ck(set(effects)=={'U:REUSE_ALLOW','U:REUSE_DENY'} and set(recv)==set(effects)==set(delivery)==set(prep)==set(kinds),'NEW_EFFECT_IDS')
    for rid,e in effects.items():
        q=json.loads(e['coord']);issue=one('S_ISSUE_ISSUED',rid);cert=cs[e['cert_id']];label=rid.removeprefix('U:REUSE_')
        ck(e['status']=='ACKED' and e['ack']==1 and e['tenant']=='MESH_2' and e['epoch']==epoch and e['revision']==8
           and e['h_sha']==dg(hs) and e['label']==cert['label']==label,'EFFECT_AUTHORITY')
        box=json.loads(cert['box']);ck(q['vip'] is True and all(box[k][0]<=q[k]<=box[k][1] for k in AX) and all(hp(h,q)==label for h in hs),'ISSUE_MATH_AND_H')
        p=prep[rid];r=wire['preps'][(epoch,rid)]['response']
        ck(p['epoch']==epoch and json.loads(p['coord'])==q==r['coord'] and json.loads(p['response'])==r and p['response_sha']==dg(r),'ISSUE_REAL_PREPARATION')
        ck(pub['seq']<issue['seq'] and one('PREPARE_REQUEST',rid)['seq']<issue['seq'],'PREISSUE_AUTHORITY_AND_PREP')
        already=old['paid']+[p for pid,p in np.items() if payevents[pid]['seq']<issue['seq']]
        ck(tuple(q[k] for k in AX) not in prior and all(json.loads(p['coord'])!=q for p in already),'SEMANTIC_NOVEL_BEFORE_ISSUE')
        ck(kinds[rid]=={'id':rid,'kind':'CERTIFIED_NONEXACT','evidence_id':links[e['cert_id']]},'EFFECT_KIND')
        payload={k:json.loads(e[k]) if k=='coord' else e[k] for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
        ck(recv[rid]=={'id':rid,'epoch':epoch,'label':label} and delivery[rid]=={'id':rid,'payload':js(payload),'sha256':dg(payload)},'RECEIVER_PAYLOAD')
        rec=one('Q_RECEIVER_COMMITTED',rid);ack=one('Q_ACK_COMMITTED',rid)
        ck(issue['seq']<rec['seq']<ack['seq']<payevents['U:POST_'+label]['seq'] and rec['d']['payload_sha256']==ack['d']['payload_sha256']==dg(payload),'POST_ISSUE_CHECK_ORDER')
        ck(np['U:POST_'+label]['label']==label and json.loads(np['U:POST_'+label]['coord'])==q,'PAID_POST_ISSUE_MATCH')
        ck(one('Q_ACK_REPEAT',rid)['seq']>ack['seq'],'DEDUPLICATED_RETRY')
    end=one('S_REVOKE_REVOKED','U:END')
    ck(end['seq']>max(payevents['U:POST_'+l]['seq'] for l in validation) and one('S_ISSUE_DENIED','U:AFTER_END')['seq']>end['seq'],'FINAL_REVOCATION_ORDER')
    ck(fences['MESH_2']=={'tenant':'MESH_2','epoch':epoch,'revision':9,'status':'OFF',
       'worker_sha':sha((code/'WORKER_C5R.py').read_bytes()),'program_sha':wire['binding'],'h_sha':dg(hs),'repair_sha':ver['id']},'FINAL_FENCE')
    ck(not any(r['status']=='ACTIVE' for name in ('certificates','children','family_versions') for r in data[name]),'NO_RESIDUAL_AUTHORITY')
    rep=load(work/'REPORT.json')
    ck(rep['new_native_graph_origins']==12 and rep['new_http_events']==50 and rep['new_certified_deliveries']==2 and
       rep['family_sizes']==[4,2,2,0,1] and rep['receiver_effects_total']==10,'REPORT_MATCHES_RAW')
    return {'status':'PASS_INDEPENDENT_OFFLINE_C5U','parent_sha256':PIN,'unchanged_parent_code_files':130,
      'immutable_baseline_events':len(old['events']),'baseline_semantics_reaudited':deep,'historical_family_sizes':[4,2,2,0],
      'bounded_language_sizes':[23,38],'recovered_hypotheses':hs,'new_paid_origin_calls':12,'new_http_events':50,
      'fresh_validation_checkpoint_resumptions':2,'new_range_certificates':2,'new_certified_deliveries':2,
      'post_issue_paid_matches':2,'historical_receiver_effects':8,'receiver_effects_total':10,
      'runtime_invalid_recoveries_rejected':5,'new_gate_denials':4,'finite_range_points':mathpoints,
      'coarse_counterexample_retained':True,'original_g1_unchanged':True,'independent_flow_algorithm':'EDMONDS_KARP',
      'scope':'ONE_PREDECLARED_REFINEMENT_ON_NATIVE_HISTORY_COPY_FRESH_LOCAL_EPOCH_NOT_GENERAL_SYNTHESIS'}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('work','code','parent','parent-s','parent-h','parent-o'):p.add_argument('--'+n,required=True)
    p.add_argument('--negative',action='store_true');a=p.parse_args()
    r=check(a.work,a.code,a.parent,a.parent_s,a.parent_h,a.parent_o)
    if a.negative:
        from NEGATIVES_C5U import run_negatives
        cases=run_negatives(a.work,a.code,a.parent,a.parent_s,a.parent_h,a.parent_o,check)
        r['negative_cases']=cases;r['semantic_mutations_rejected']=len(cases)
    print(js(r),flush=True)
