"""Independent C6J semantic evidence audit. Does not import RUN, GUARD,
KERNEL, learnable grammar, adapter or physical service code. Reconstructs
physical graph max-flow with Dinic, SQL, signed JOIN, monitored causal order,
family revisions, proofs, deliveries, monitor batch gating and static challenge.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6G import expected,predicate,new_family,region

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(o):return hashlib.sha256(js(o).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(v,reason):
    if not v:raise AssertionError('AUDIT_C6J_'+reason)
def readjsonl(p):return [json.loads(n) for n in Path(p).read_text().splitlines()]
def get(c,table,id):return c.execute('SELECT * FROM '+table+' WHERE id=?',(id,)).fetchone()
def seq(events,op,rid=None):
    matches=[e['seq'] for e in events if e['op']==op and (rid is None or json.loads(e['payload']).get('id')==rid)]
    ck(len(matches)==1,'EVENT_MISSING_DUPLICATE_'+op+'_'+str(rid));return matches[0]
def original_models():return [{'id':f'OLD_{off}_{width}','kind':'OLD_INTERVAL','offset':off,'width':width} for off in range(20,28) for width in (0,1)]
def expected_grid():
    g={'balance':68,'credit':28,'amount':28,'vip':True};s={'stock':14,'reserved':1,'locked':0,'requested':5}
    return [{'graph':{**g,'balance':b,'credit':c},'sql':{**s,'locked':l}}
      for b in (68,69) for c in (27,28,29,30) for l in (0,1,2,3)]

def audit(work,code,deep=True):
    work=Path(work);code=Path(code)
    c=sqlite3.connect(work/'UNIFIED_C6J.sqlite');c.row_factory=sqlite3.Row
    sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
    jc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jc.row_factory=sqlite3.Row
    try:
        for con in (c,sc,jc):ck(con.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
        ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'THREE_EPOCHS_OFF')
        for d,s in (('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6G.py')):
            ck(eps[d]['source_sha']==sha((code/s).read_bytes()),'PINNED_SOURCE_'+d)
        events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
        for i,e in enumerate(events,1):
            ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN')
            prev=e['digest']
        proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=proto['profile_definitions'][proto['tenants']['MESH_2']]
        gr=readjsonl(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gp=readjsonl(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');gw=readjsonl(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
        sr=readjsonl(work/'LIVE_SQL/SQL_RECORDS.jsonl');sw=readjsonl(work/'LIVE_SQL/SQL_HTTP.jsonl')
        jr=readjsonl(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jw=readjsonl(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
        gb={r['id']:r for r in gr};sb={r['id']:r for r in sr};jb={r['id']:r for r in jr}
        ck(len(gb)==len(gr)==58 and len(sb)==len(sr)==57 and len(jb)==len(jr)==44 and len(gp)==len(gr),'PHYSICAL_RECORD_COUNTS')
        skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
        jexpired=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(jexpired['expired_key_hex'])
        ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and jexpired['final_phase']==1,'KEY_EPOCH_BIND')
        sqlrows={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')}
        joinrows={r['request_id']:r for r in jc.execute('SELECT * FROM physical')}
        ck(len(sqlrows)==len(sr) and len(joinrows)==len(jr),'PHYSICAL_SQL_ROWS')
        for r in gr:
            q=r['coord'];o=r['origin_receipt'];graph=graph_from_spec(spec,q)
            flow=dinic(graph) if deep else o['max_flow']
            truth='ALLOW' if q['vip'] and flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
            ck(r['label']==o['final_label']==truth and flow==o['max_flow'] and o['graph_sha256']==dg(graph),'GRAPH_INDEPENDENT_DINIC')
            ck(o['request']['tenant_id']=='MESH_2' and all(o['request'][k]==q[k] for k in ('balance','credit','amount','vip')),'GRAPH_SOURCE_REQUEST_BIND')
            ck(o['receipt']>=1 and gp[o['receipt']-1]==o and r['epoch']==eps['GRAPH']['epoch'] and r['source_sha']==eps['GRAPH']['source_sha'],'GRAPH_RECEIPT_FILE_EPOCH')
            cap=collections.Counter();flows=collections.Counter();balance=[0]*graph['n']
            for a,b,v in graph['edges']:cap[a,b]+=v
            for a,b,v in o['edge_flows']:
                ck(v>=0,'GRAPH_NEGATIVE_FLOW');flows[a,b]+=v;balance[a]+=v;balance[b]-=v
            ck(all(k in cap and v<=cap[k] for k,v in flows.items()) and all(balance[i]==(flow if i==graph['source'] else -flow if i==graph['sink'] else 0) for i in range(graph['n'])),'GRAPH_PRIMAL_FEASIBILITY')
            span=gw[r['wire_start']-1:r['wire_end']]
            want=['opaque_origin'] if r['mode']=='CP3' else ['prepare','opaque_origin'] if r['mode']=='CP2' else ['normalize','context','prepare','opaque_origin']
            ck([x['service'] for x in span]==want and span[-1]['response']['result']==truth,'GRAPH_REAL_HTTP_SUFFIX')
        for r in sr:
            q=r['coord'];o=r['origin_receipt'];row=sqlrows.get(r['id'])
            truth='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
            ck(row and o['label']==r['label']==row['decision']==truth and o['sql_row_id']==row['id'] and all(row[k]==q[k] for k in q),'SQL_REAL_TRANSACTION')
            ck(r['epoch']==eps['SQL']['epoch'] and o['epoch']==r['epoch'] and r['source_sha']==eps['SQL']['source_sha'],'SQL_SOURCE_EPOCH')
            ck(hmac.compare_digest(hmac.new(skey,js({k:v for k,v in o.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),o['mac']),'SQL_HMAC')
            trace=[t for t in sw if t['endpoint']=='/origin' and t['request']['id']==r['id']]
            ck(len(trace)==1 and trace[0]['request']['q']==q and trace[0]['response']==o,'SQL_TRACE_BIND')
            suffix=[t['endpoint'] for t in sw if t['request']['id']==r['id']]
            ck(suffix==(['/origin'] if r['mode']=='CP3' else ['/prepare','/origin'] if r['mode']=='CP2' else ['/normalize','/prepare','/origin']),'SQL_REAL_HTTP_SUFFIX')
        phases=[]
        for r in jr:
            q=r['coord'];o=r['join_receipt'];row=joinrows.get(r['id']);phase=o['phase'];a=r['graph_receipt'];b=r['sql_receipt']
            ck(gb.get(a['id'])==a and sb.get(b['id'])==b and a['coord']==q['graph'] and b['coord']==q['sql'],'JOIN_PARENT_ORIGINS')
            ck(r['graph_receipt_sha']==dg(a) and r['sql_receipt_sha']==dg(b) and r['graph_label']==a['label'] and r['sql_label']==b['label'],'JOIN_PARENT_SHA_LABEL')
            ck(row and row['id']==o['seq'] and row['phase']==phase and row['coord']==js(q) and row['receipt_sha']==dg(o) and row['source_graph_sha']==dg(a) and row['source_sql_sha']==dg(b),'JOIN_PHYSICAL_SQL_ROW')
            ck(o['coord']==q and o['id']==r['id'] and o['epoch']==eps['JOINT']['epoch'] and r['label']==o['label']==row['label']==expected(q,phase,a['label'],b['label']),'JOIN_INDEPENDENT_PROGRAM')
            ck(hmac.compare_digest(hmac.new(jkey,js({k:v for k,v in o.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),o['mac']),'JOIN_HMAC')
            trace=[t for t in jw if t['op']=='/join' and t['request']['id']==r['id']]
            ck(len(trace)==1 and trace[0]['response']==o and trace[0]['request']['graph_receipt_sha']==dg(a) and trace[0]['request']['sql_receipt_sha']==dg(b),'JOIN_RAW_HTTP_TRACE')
            phases.append(phase)
        ck(phases==sorted(phases) and phases.count(0)>=4 and phases.count(1)>=35,'SINGLE_PHYSICAL_SHIFT')
        flips=[t for t in jw if t['op']=='/control/flip']
        ck(len(flips)==1 and len([t for t in jw if t['op']=='/join'])==len(jr),'CONTROL_SINGLE_FLIP')
        control=flips[0]['response']
        ck(control['epoch']==eps['JOINT']['epoch'] and control['phase']==1 and hmac.compare_digest(control['mac'],hmac.new(jkey,js({k:v for k,v in control.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()),'CONTROL_SIGNED')
        admin=json.loads((work/'ADMIN_HIDDEN_C6J.json').read_text())
        ck(admin['reply']==control and admin['not_delivered_to_controller'] is True and admin['learner_observations_only'] is True and admin['admin_pid']>0,'ADMIN_SEPARATE_PROCESS')
        ck(not any(e['op'] in ('C6I_ADMIN_POLICY_SHIFT','POLICY_FLIP_SIGNAL','ADMIN_CONTROL') for e in events),'NO_CONTROLLER_ADMIN_NOTIFICATION')
        paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
        for p in paid.values():
            rc=json.loads(p['receipt'])
            ck(p['receipt_sha']==dg(rc) and p['domain'] in eps and p['id']==rc['id'] and p['domain'] in ('GRAPH','SQL','JOINT') and rc['epoch']==p['epoch']==eps[p['domain']]['epoch'] and rc['label']==p['label'] and rc['coord']==json.loads(p['coord']),'LEDGER_PHYSICAL_BIND')
            if p['domain']=='JOINT':ck(jb[p['id']]==rc,'PAID_JOINT_BACKEND_BIND')
        # Same semantic point, opposite physically signed labels, no policy signal.
        before=paid['C6J:MONITOR:PRE'];after=paid['C6J:MONITOR:POST'];preq=json.loads(before['coord'])
        ck(before['label']=='ALLOW' and after['label']=='DENY' and before['coord']==after['coord'] and jb[before['id']]['join_receipt']['phase']==0 and jb[after['id']]['join_receipt']['phase']==1,'SAME_COORD_CONTRADICTION')
        canary_traces=[i for i,t in enumerate(jw) if t['op']=='/join' and t['request']['id'] in (before['id'],after['id'])]
        flip_pos=next(i for i,t in enumerate(jw) if t['op']=='/control/flip')
        ck(len(canary_traces)==2 and canary_traces[0]<flip_pos<canary_traces[1],'PHYSICAL_JOIN_FLIP_BETWEEN_CANARIES')
        guards=list(c.execute('SELECT * FROM blind_monitor ORDER BY armed_event'))
        ck(len(guards)==3 and [(r['ticket'],r['revision'],r['state'],r['physical_id'],r['expected'],r['actual']) for r in guards]==[
          ('C6J:PRE_BATCH',1,'PASS','C6J:MONITOR:PRE','ALLOW','ALLOW'),
          ('C6J:POST_BATCH',1,'QUARANTINED','C6J:MONITOR:POST','ALLOW','DENY'),
          ('C6J:REV3_BATCH',3,'PASS','C6J:MONITOR:REV3','ALLOW','ALLOW')],'MONITOR_TICKETS_AND_OBSERVATIONS')
        for r in guards:
            p=paid[r['physical_id']]
            ck(r['receipt_sha']==p['receipt_sha'] and r['domain']=='JOINT' and r['observation_event']>r['armed_event'] and r['actual']==p['label'],'MONITOR_PAID_PROVENANCE')
            arm=events[r['armed_event']-1];ck(arm['op']=='BLIND_MONITOR_ARM' and json.loads(arm['payload'])=={'ticket':r['ticket'],'revision':r['revision'],'expected':r['expected'],'reason':r['reason']},'MONITOR_ARM_EVENT_BIND')
            e=events[r['observation_event']-1]
            ck(e['op']=='PAID' and json.loads(e['payload'])['id']==r['physical_id'],'MONITOR_PHYSICAL_ORDER')
        denials=list(c.execute('SELECT * FROM blind_denial'))
        ck(len(denials)==1 and denials[0]['id']=='C6J:OLD:PENDING' and denials[0]['ticket']=='C6J:POST_BATCH' and denials[0]['reason']=='MONITOR_FRESHNESS_REQUIRED','UNVALIDATED_BATCH_DENIED')
        denied=events[denials[0]['receipt_event']-1]
        ck(denied['op']=='BLIND_RELEASE_DENIED' and json.loads(denied['payload'])['id']==denials[0]['id'],'DENIAL_EVENT_PROVENANCE')
        # A committed old ACK is not retrospectively declared incorrect.
        issues={r['id']:r for r in c.execute("SELECT * FROM issues WHERE domain='JOINT'")}
        ack={r['id']:r for r in c.execute("SELECT * FROM receiver WHERE domain='JOINT'")}
        ck(set(issues)=={'C6J:OLD:ACKED','C6J:OLD:PENDING','C6J:REV3:ALLOW','C6J:REV3:DENY'},'FOUR_JOINT_ISSUES')
        ck({i:v['status'] for i,v in issues.items()}=={'C6J:OLD:ACKED':'ACKED','C6J:OLD:PENDING':'CANCELLED','C6J:REV3:ALLOW':'ACKED','C6J:REV3:DENY':'ACKED'},'JOINT_ISSUE_FINAL_STATES')
        ck(set(ack)=={'C6J:OLD:ACKED','C6J:REV3:ALLOW','C6J:REV3:DENY'},'THREE_JOINT_ACKS')
        ck(paid['C6J:OLD:POST']['label']=='ALLOW' and paid['C6J:OLD:POST']['coord']==issues['C6J:OLD:ACKED']['coord'],'VALID_OLD_COMPLETED_EFFECT')
        require_id=lambda name: seq(events,name)
        aseq=seq(events,'DURABLE_ACK','C6J:OLD:ACKED');marm=guards[1]['armed_event'];hidden=seq(events,'PAID','C6J:MONITOR:POST');quar=require_id('BLIND_SCOPED_QUARANTINE')
        ck(aseq<marm<denials[0]['receipt_event']<hidden<quar,'BLIND_MONITOR_CAUSAL_ORDER')
        quarant=next(e for e in events if e['op']=='BLIND_SCOPED_QUARANTINE')
        ck(json.loads(quarant['payload'])=={'ticket':'C6J:POST_BATCH','physical_id':'C6J:MONITOR:POST','reason':'SIGNED_SAME_COORD_OPPOSITE_LABEL_AFTER_ARM','certs_revoked':1,'pending_cancelled':1},'SCOPED_QUARANTINE_SEMANTIC_EVENT')
        ck(not any(e['op']=='TRUST_PARENT_REVOKED' for e in events),'NO_PARENT_SCOPE_REVOKED')
        # Distinct active parent domains were still live when JOIN was fenced.
        for domain in ('GRAPH','SQL'):
            certs=list(c.execute('SELECT * FROM certificates WHERE domain=? AND revision=2',(domain,)))
            ck(len(certs)==2 and all(r['status']=='REVOKED' for r in certs),'PARENTS_CLOSED_AT_END')
            ck(not any(e['op']=='BLIND_SCOPED_QUARANTINE' and e['domain']==domain for e in events),'PARENT_NOT_QUARANTINED')
        families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
        ck(len(families)==3 and [r['revision'] for r in families]==[1,2,3] and [r['parent'] for r in families]==[None,1,2] and [r['status'] for r in families]==['OFF','OFF','ACTIVE'],'REPAIR_REVISION_LINEAGE')
        ids=[['C6J:OLD:NEG','C6J:OLD:E1'],
          ['C6J:PH1:E1','C6J:PH1:E2','C6J:REPAIR:GRAPH'],
          ['C6J:PH1:E1','C6J:PH1:E2','C6J:REPAIR:GRAPH','C6J:MONITOR:POST','C6J:REPAIR:VALIDATE']]
        old=[h for h in original_models() if all(predicate(h,json.loads(paid[x]['coord']))==paid[x]['label'] for x in ids[0])]
        ck(len(old)==2 and old==json.loads(families[0]['models']),'SOURCE_OLD_H')
        new=new_family((json.loads(paid['C6J:PH1:E1']['coord']),paid['C6J:PH1:E1']['label']),
                       (json.loads(paid['C6J:PH1:E2']['coord']),paid['C6J:PH1:E2']['label']))
        ck(len(new)==4,'SOURCE_NEW_GRAMMAR_FOUR')
        g=paid['C6J:REPAIR:GRAPH'];models2=[h for h in new if predicate(h,json.loads(g['coord']))==g['label']]
        models1=[h for h in models2 if predicate(h,preq)==after['label']]
        ck(len(models2)==2 and len(models1)==1 and models1[0]['feature']=='g.credit-s.locked' and models1[0]['threshold']==28,'REPAIR_FROM_SIGNED_BLIND_CANARY')
        for r,expect,family_ids in zip(families,(old,models2,models1),ids):
            ck(json.loads(r['models'])==expect and json.loads(r['evidence'])==family_ids,'H_FAMILY_EVIDENCE_AND_MODELS')
            ck(all(paid[x]['domain']=='JOINT' and all(predicate(h,json.loads(paid[x]['coord']))==paid[x]['label'] for h in expect) for x in family_ids),'H_NO_HIDDEN_POLICY_INJECTED')
        certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"))
        ck(len(certs)==3 and all(r['status']=='REVOKED' for r in certs),'JOINT_CERT_COUNT_CLOSED')
        checks=0
        for cr in certs:
            box=json.loads(cr['box']);pr=json.loads(cr['proof']);rev=cr['revision'];models=json.loads(families[rev-1]['models']);src=paid[cr['source']]
            pts=list(region(box));ck(0<len(pts)<=250,'CERT_BOX_BOUND')
            ck(json.loads(src['coord']) in pts and src['label']==cr['label'],'CERT_PHYSICAL_SOURCE')
            phase=0 if rev==1 else 1
            ck(all(expected(q,phase)==cr['label'] and all(predicate(h,q)==cr['label'] for h in models) for q in pts),'CERT_INDEPENDENT_ALL_POINTS')
            ck(pr['source_sha']==eps['JOINT']['source_sha'] and pr['epoch']==eps['JOINT']['epoch'] and pr['revision']==rev and pr['box']==box and pr['label']==cr['label'] and pr['phase']==phase and pr['h_sha']==dg(models) and pr['anchor_sha']==src['receipt_sha'] and pr['points']==len(pts),'CERT_PROOF_LINEAGE')
            ck(pr['phase_control_sha']==(None if phase==0 else dg(control)),'CERT_HIDDEN_ADMIN_ONLY_AFTER_OBSERVATION')
            for binding in pr['parent_bindings']:
                rr=c.execute('SELECT * FROM certificates WHERE id=?',(binding['id'],)).fetchone()
                ck(rr and rr['domain']==binding['domain'] and rr['revision']==binding['revision'] and rr['epoch']==binding['epoch'] and rr['source']==binding['source'] and binding['proof_sha']==dg(json.loads(rr['proof'])),'CERT_PARENT_GRAPH_SQL_BIND')
            checks+=len(pts)
        # Three nonexact child reuses; no origin at issuance, ACK remains durable.
        routes=list(c.execute('SELECT * FROM blind_route'));ck(len(routes)==3,'THREE_REUSE_ROUTES')
        expected_routes={'C6J:OLD:ACKED':('C6J:OLD:E1',1,'ALLOW'),
          'C6J:REV3:ALLOW':('C6J:REPAIR:VALIDATE',3,'ALLOW'),
          'C6J:REV3:DENY':('C6J:MONITOR:POST',3,'DENY')}
        for r in routes:
            ck(r['id'] in expected_routes,'UNKNOWN_ROUTE');src,rev,label=expected_routes[r['id']]
            issued=issues[r['id']];source=paid[src];rec=ack[r['id']];pt=json.loads(r['coord'])
            ck(r['source']==src and r['revision']==rev and r['cert']==issued['certificate'] and issued['revision']==rev and issued['label']==rec['label']==label and issued['coord']==r['coord'] and r['source_receipt_sha']==source['receipt_sha'],'YCHILD_SOURCE_PROOF_BIND')
            ck(js(pt)!=source['coord'] and r['receiver_sha']==rec['receipt_sha'],'YCHILD_NONEXACT_AND_ACK')
            ck(rec['receipt_sha']==dg({'id':r['id'],'domain':'JOINT','revision':rev,'epoch':eps['JOINT']['epoch'],'label':label,'coord':pt,'cert':issued['certificate']}),'YCHILD_RECEIVER_HASH')
            issuer=seq(events,'CROSS_PENDING',r['id']);ack_at=seq(events,'DURABLE_ACK',r['id']);reuse=seq(events,'BLIND_YCHILD_REUSE',r['id'])
            ck(issuer<ack_at<reuse and not any(e['domain']=='JOINT' and e['op']=='PAID' and e['seq']<ack_at and json.loads(e['payload'])['coord']==pt for e in events),'YCHILD_NO_PAID_BEFORE_ACK')
            r_event=events[reuse-1]
            ck(json.loads(r_event['payload'])=={'id':r['id'],'revision':rev,'source':src,'cert':r['cert'],'coord_sha':dg(pt),'source_receipt_sha':source['receipt_sha'],'receiver_sha':rec['receipt_sha'],'paid_at_issue':False},'YCHILD_EVENT_SEMANTICS')
            if rev==1:ck(ack_at<hidden,'OLD_ACK_BEFORE_DRIFT_DETECTED')
            else:
                ck(ack_at>guards[2]['observation_event'],'NEW_ROUTE_AFTER_REV3_FRESH_CANARY')
                posted=paid.get(r['id']+':POST')
                ck(posted and posted['label']==label and posted['coord']==r['coord'] and seq(events,'PAID',r['id']+':POST')>ack_at,'PAID_POST_AFTER_REUSE')
        # Challenge grid fixed and written before hidden change. Auditor recomputes each point.
        case=get(c,'blind_case','C6J:GRID');ck(case and case['kind']=='PRECOMMITTED_BEFORE_HIDDEN_FLIP','CHALLENGE_HAS_PRECOMMIT')
        payload=json.loads(case['payload']);grid=expected_grid();ck(payload=={'grid':grid,'sha':dg(grid),'points':32},'CHALLENGE_GRID_SEALED')
        precomm=next(e for e in events if e['op']=='BLIND_CHALLENGE_PRECOMMIT')
        ck(json.loads(precomm['payload'])=={'digest':dg(grid),'points':32,'admin_signal_to_controller':False} and precomm['seq']<hidden,'CHALLENGE_EVENT_PRECOMMITTED')
        static=0;p1=0
        for i,pt in enumerate(grid):
            r=paid.get('C6J:CHALLENGE:'+str(i))
            ck(r and r['coord']==js(pt),'CHALLENGE_REAL_PAID_'+str(i))
            ck(jb[r['id']]['join_receipt']['phase']==1,'CHALLENGE_AFTER_FLIP')
            lab=r['label'];ck(expected(pt,1)==lab,'CHALLENGE_ORIGIN_TRUTH')
            static+=int('ALLOW'!=lab);p1+=int(predicate(models1[0],pt)!=lab)
        ck(static==20 and p1==0,'FAIR_COMPARISON_EXPECTED_ERRORS')
        last=next(e for e in events if e['op']=='BLIND_COMPARISON_COMPLETE')
        ck(json.loads(last['payload'])=={'grid_sha':dg(grid),'physical':32,'old_static_errors':20,'repaired_errors':0,'oracle_errors':0,'oracle_origin_cost':32,'equal_information_adaptive_baseline':'CAN_MATCH_P1_GIVEN_SAME_H_AND_EVIDENCE'},'CHALLENGE_COMPARISON_EVENT_BIND')
        # Bind monitor events, not just hash chain. Unknown event/policy signal to learner forbidden.
        known_mon={'BLIND_MONITOR_ARM','BLIND_MONITOR_OBSERVED','BLIND_RELEASE_DENIED','BLIND_SCOPED_QUARANTINE'}
        for e in events:
            if e['op']=='BLIND_MONITOR_OBSERVED':
                v=json.loads(e['payload']);r=next((x for x in guards if x['ticket']==v['ticket']),None)
                ck(r and v=={'ticket':r['ticket'],'physical_id':r['physical_id'],'label':r['actual'],'expected':r['expected'],'match':r['actual']==r['expected'],'receipt_sha':r['receipt_sha']},'MONITOR_SEMANTIC_EVENT_BIND')
        report=json.loads((work/'RUN_REPORT_C6J.json').read_text())
        ck(report['status']=='PASS_LOCAL_C6J_BLIND_CANARY_SCOPED_REPAIR' and report['challenge']['states']==32 and report['challenge']['static_errors']==20 and report['challenge']['p1_errors']==0 and report['family_h']==[16,4,2,1] and report['pre_flip_ack_was_valid'] is True,'RUN_REPORT_MATCH')
        out={'status':'PASS_INDEPENDENT_OFFLINE_C6J','physical_origins':{'GRAPH':len(gr),'SQL':len(sr),'JOIN':len(jr)},
         'graph_dinic_recomputed':len(gr) if deep else 0,'sql_signed_verified':len(sr),'join_signed_verified':len(jr),
         'event_chain_verified':len(events),'finite_scope_points_verified':checks,
         'blind_monitor_same_coord_contradiction':True,'admin_flip_outside_controller':True,
         'stale_batch_denied_before_monitor':True,'scoped_join_only_quarantine':True,
         'old_ack_was_valid_when_sent':True,'blind_canary_reused_as_repair_evidence':True,
         'families':[16,4,2,1],'new_nonexact_ychild_routes':2,'paid_post_matches':2,
         'challenge_32':{'old_static_errors':static,'p1_errors':p1,'omniscient_oracle_errors':0},
         'scope':'ONE_CONTROLLED_HIDDEN_TO_MONITOR_FLIP_ONE_LOCAL_HOST_KNOWN_TRUSTED_POLICY_NOT_FULL_ASFILED'}
        (work/'AUDIT_RESULT_C6J.json').write_text(js(out)+'\n')
        print(js(out),flush=True)
        return out
    finally:c.close();sc.close();jc.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    a=p.parse_args();audit(a.work,a.code)
