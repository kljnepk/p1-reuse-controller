"""Independent offline semantic auditor for C5W. Deliberately does NOT import RUN_C5W,
uses independent Edmonds-Karp and independent policy evaluation; verifies original
C5V ledger prefix, origin receipts, fault, credentials and durable receiver effects.
The known lab graph/policy remains an explicit assumption, not remote attestation.
"""
from __future__ import annotations
import argparse,collections,hashlib,itertools,json,sqlite3
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sh(x):return hashlib.sha256(x).hexdigest()
def ck(v,why):
    if not v:raise ValueError('AUDIT_C5W_'+why)
def load(p):return json.loads(Path(p).read_text())
AX=('balance','credit','amount')
BOX={'balance':[68,70],'credit':[28,30],'amount':[28,30],'vip':True}
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
POLICY={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
BAD=dict(POLICY,fixture_id='C5W_INTENTIONAL_SILENT_DRIFT',combined_floor=75)

def inside(p,b):return p['vip'] is True and all(b[k][0]<=p[k]<=b[k][1] for k in AX)
def graph(spec,pt):
    edges=[]
    for a,b,definition in spec['edges']:
        if type(definition) is int:value=definition
        else:
            ck(definition['field'] in ('balance','credit'),'GRAPH_VARIABLE')
            value=pt[definition['field']] if not definition.get('gate') or pt[definition['gate']] else 0
        edges.append([a,b,value])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}
def ek(g):
    n=g['n'];source=g['source'];sink=g['sink'];res=[{} for _ in range(n)]
    for u,v,cap in g['edges']:
        ck(type(cap) is int and cap>=0,'CAPACITY')
        res[u][v]=res[u].get(v,0)+cap;res[v].setdefault(u,0)
    total=0
    while True:
        par={source:None};q=collections.deque([source])
        while q and sink not in par:
            u=q.popleft()
            for v,cap in res[u].items():
                if cap>0 and v not in par:par[v]=u;q.append(v)
        if sink not in par:break
        f=10**60;v=sink
        while v!=source:u=par[v];f=min(f,res[u][v]);v=u
        v=sink
        while v!=source:
            u=par[v];res[u][v]-=f;res[v][u]=res[v].get(u,0)+f;v=u
        total+=f
    side={source};q=[source]
    for u in q:
        for v,cap in res[u].items():
            if cap>0 and v not in side:side.add(v);q.append(v)
    return total,side

def check_flow(g,flows,amount):
    ck(type(flows) is list,'PRIMAL_TYPE')
    caps={(u,v):v0 for u,v,v0 in g['edges']};seen=set();net=[0]*g['n']
    for u,v,f in flows:
        ck((u,v) in caps and (u,v) not in seen and type(f) is int and 0<=f<=caps[u,v],'PRIMAL_EDGE')
        seen.add((u,v));net[u]+=f;net[v]-=f
    ck(all(net[i]==(amount if i==g['source'] else -amount if i==g['sink'] else 0)
           for i in range(g['n'])),'PRIMAL_CONSERVATION')

def audit(work,code):
    work=Path(work);code=Path(code)
    c=sqlite3.connect(str(work/'LIVE.sqlite'));c.row_factory=sqlite3.Row
    try:
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
        rep=load(work/'REPORT_C5W.json');base=load(work/'REPORT_C5V.json')
        ck(rep['status']=='PASS_LOCAL_C5W_LATE_DRIFT_QUARANTINE_SCOPED_RECOVERY' and
           rep['one_sqlite_ledger'] is True and base['family_sizes']==[4,2,2,0,1],'REPORTS')
        prefix=rep['original_c5v_prefix_event_max']
        ck(dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix,))])==
           rep['c5v_prefix_event_sha'],'UNMODIFIED_CAUSAL_LEDGER_PREFIX')
        ck(c.execute('SELECT count(*) FROM diagnostic').fetchone()[0]==1 and
           [len(json.loads(r[0])) for r in c.execute('SELECT models FROM family_versions ORDER BY rowid')]==[4,2,2,0,1],
           'PARENT_CAUSAL_LINEAGE')
        ck(load(work/'PRE_C5W_AUDIT.json')['status']=='PASS_OFFLINE_C5V_CAUSAL_CAPABILITY',
           'PARENT_AUDIT_SAVED')
        ck(tuple(c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone())==('OFF',13),
           'FINAL_FENCE')
        root=dict(c.execute('SELECT * FROM w_root').fetchone())
        ck(root['tenant']=='MESH_2' and root['status']=='OFF' and root['revision']==12,'ROOT_FINAL_OFF')
        versions=[dict(r) for r in c.execute('SELECT * FROM w_cert ORDER BY revision')]
        ck(len(versions)==2 and [x['revision'] for x in versions]==[10,12] and
           all(x['status']=='REVOKED' for x in versions),'CERT_REVOKED_FINAL')
        ep1=versions[0]['epoch'];ep2=versions[1]['epoch']
        ck(ep1!=ep2 and ep2==root['epoch'],'FRESH_EPOCH')
        service_sha=sh((code/'SERVICE_C5W.py').read_bytes())
        ck(rep['fault_service_sha256']==service_sha,'SERVICE_SHA')
        spec=load(code/'INPUTS/PROTOCOL_M3B.json')['profile_definitions']['MESH_2']
        ck(dg(POLICY)!=dg(BAD),'REAL_POLICY_CHANGE')
        paid=[dict(r) for r in c.execute('SELECT * FROM w_paid ORDER BY rowid')]
        ck(len(paid)==8 and len({r['id'] for r in paid})==8,'EIGHT_FRESH_PHYSICAL_ORIGINS')
        by_id={r['id']:r for r in paid}
        ck(set(by_id)=={'W:SOURCE_1','W:VALIDATE_1','W:AUDIT:W:ISSUE_A',
           'W:AUDIT:W:ISSUE_B','W:SOURCE_2','W:VALIDATE_2_A','W:VALIDATE_2_D',
           'W:AUDIT:W:ISSUE_C'},'PAID_IDS')
        receipts={}
        wire_events={}
        http_counts={}
        ready_nonces=set();pids=set()
        for num,epoch in [(1,ep1),(2,ep2)]:
            folder=work/'LATE'/('EPISODE_'+str(num))
            info=load(folder/'READY.json');end=load(folder/'END.json')
            ck(info['fault_service_sha256']==service_sha and end['service_sha256']==service_sha and
                info['service_pid']==end['worker_pid'] and end['epoch']==epoch,'SERVICE_PROCESS_AND_CODE')
            ck(info['session_nonce'] not in ready_nonces and info['service_pid'] not in pids,'NEW_REAL_PROCESS')
            ready_nonces.add(info['session_nonce']);pids.add(info['service_pid'])
            ck(info['policy_sha256']['MESH_2']==dg(POLICY),'READY_ORIGINAL_POLICY')
            lines=[json.loads(s) for s in (folder/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
            raw=[json.loads(s) for s in (folder/'HTTP.jsonl').read_text().splitlines()]
            ck(len(lines)==4 and len([x for x in raw if x['service']=='opaque_origin'])==4,
               'NATIVE_GRAPH_ORIGIN_COUNT_'+str(num))
            ck(len(raw)==end['calls'] and all(e['seq']==j+1 for j,e in enumerate(raw)),
               'WIRE_SEQUENCE_'+str(num))
            http_counts[num]=len(raw)
            receipts[epoch]=lines
            wire_events[epoch]=raw
            if num==1:
                ck((folder/'SWITCH.txt').is_file(),'DRIFT_MARKER_MISSING')
                ck((folder/'SWITCH.txt').read_text().strip()==
                   'C5W_CONTROLLED_AFTER_ISSUE_PHYSICAL_POLICY_DRIFT','CONTROLLED_DRIFT_MARKER')
            else:ck(not (folder/'SWITCH.txt').exists(),'RESTORATION_NO_DRIFT_MARKER')
        origin_count=0;policy_mismatches=0
        for row in paid:
            packed=json.loads(row['receipt_json']);req=packed['request'];rec=packed['origin_receipt']
            prep=packed['prepared'];pt=json.loads(row['coord']);epoch=row['epoch'];label=row['label']
            ck(epoch in receipts and row['service_sha']==service_sha and row['receipt_sha']==dg(packed),
               'PHYSICAL_RECEIPT_DIGEST_'+row['id'])
            ck(all(req[k]==pt[k] for k in (*AX,'vip')) and req['tenant_id']=='MESH_2' and
               prep['request']==req and prep['opaque_payload']==pt,
               'REQUEST_PREPARED_DUAL_'+row['id'])
            ck(rec in receipts[epoch] and rec['request']==req and rec['final_label']==label and
               rec['graph_sha256']==prep['graph_sha256'],'NATIVE_RECEIPT_LINK_'+row['id'])
            ck(packed['wire_event'] in wire_events[epoch] and
               packed['wire_event']['service']=='opaque_origin' and
               packed['wire_event']['seq']==row['seq'], 'RAW_WIRE_EVENT_BIND_'+row['id'])
            expected_graph=graph(spec,pt)
            ck(prep['flow_graph']==expected_graph and dg(expected_graph)==prep['graph_sha256'],
               'GRAPH_PREPARED_SHA_'+row['id'])
            maxflow,side=ek(expected_graph)
            ck(rec['max_flow']==maxflow and set(rec['cut_source_side'])==side,'INDEPENDENT_MAXFLOW_'+row['id'])
            check_flow(expected_graph,rec['edge_flows'],maxflow)
            pol=POLICY if rec['policy_sha256']==dg(POLICY) else BAD if rec['policy_sha256']==dg(BAD) else None
            ck(pol is not None and row['policy_sha']==dg(pol),'UNAUTHORIZED_POLICY_'+row['id'])
            should=('ALLOW' if (maxflow>=pt['amount'] and pt['vip'] and pt['balance']>=pol['balance_floor'] and
                 pt['balance']+pt['credit']-pt['amount']>=pol['combined_floor']) else 'DENY')
            ck(should==label==packed['response']['result'],'PHYSICAL_POLICY_'+row['id'])
            if pol==BAD:policy_mismatches+=1
            origin_count+=1
        ck(origin_count==8 and policy_mismatches==1,'ONE_REAL_DRIFTED_PHYSICAL_ORIGIN')
        certs={r['id']:r for r in versions}
        for rev,epoch,src_name in [(10,ep1,'W:SOURCE_1'),(12,ep2,'W:SOURCE_2')]:
            cert=next(x for x in versions if x['revision']==rev);proof=json.loads(cert['proof_json'])
            ck(dg(proof)==cert['id'] and cert['epoch']==epoch and proof['epoch']==epoch and
               cert['region']==js(BOX) and proof['region']==BOX and proof['revision']==rev,
               'CERT_BIND_'+str(rev))
            source=by_id[src_name];payload=json.loads(source['receipt_json']);lower=proof['source_lower']
            ck(source['epoch']==epoch and source['policy_sha']==dg(POLICY) and proof['source_id']==src_name and
               proof['source_receipt_sha']==source['receipt_sha'] and
               lower=={'balance':68,'credit':28,'amount':30,'vip':True},'SOURCE_ANCHOR_'+str(rev))
            ck(proof['source_graph_sha']==payload['prepared']['graph_sha256'] and
               proof['native_flow']==payload['origin_receipt']['max_flow'] and
               proof['native_edge_flows']==payload['origin_receipt']['edge_flows'],'SOURCE_MATH_'+str(rev))
            lg=graph(spec,lower);check_flow(lg,proof['native_edge_flows'],proof['native_flow'])
            ck(proof['native_flow']>=30 and proof['topology_sha']==dg(spec) and
               proof['policy_sha']==dg(POLICY) and proof['original_g1_sha']==dg(G1),
               'CERT_GRAPH_AND_POLICY_'+str(rev))
            ck(all(inside(dict(zip(AX,t))|{'vip':True},G1) and
                   dict(zip(AX,t))['balance']>=65 and
                   sum((t[0],t[1],-t[2]))>=61 for t in
                   itertools.product(*(range(BOX[k][0],BOX[k][1]+1) for k in AX))),
               'FULL_27_POINT_CERT_REGION')
        issues=[dict(x) for x in c.execute('SELECT * FROM w_issues ORDER BY rowid')]
        ck([x['id'] for x in issues]==['W:ISSUE_A','W:ISSUE_B','W:ISSUE_C'] and
           [x['revision'] for x in issues]==[10,10,12],'ISSUE_SEQUENCE')
        prior={tuple(json.loads(r[0])[k] for k in AX) for r in c.execute('SELECT coord FROM paid')}
        old_effects={tuple(json.loads(r[0])[k] for k in AX)
                     for r in c.execute('SELECT coord FROM effects WHERE id NOT LIKE "W:%"')}
        used=set()
        for issue in issues:
            coord=json.loads(issue['coord']);key=tuple(coord[k] for k in AX)
            ck(key not in prior|old_effects|used and inside(coord,BOX) and issue['label']=='ALLOW',
               'SEMANTICALLY_NEW_CERTIFIED_ISSUE_'+issue['id'])
            used.add(key)
            cert=certs[issue['cert_id']]
            ck(cert['epoch']==issue['epoch'] and cert['revision']==issue['revision'] and
               issue['proof_sha']==issue['cert_id'],'CERTIFIED_ISSUE_SCOPE_'+issue['id'])
            e=c.execute('SELECT * FROM effects WHERE id=?',(issue['id'],)).fetchone();r=c.execute(
                'SELECT * FROM receiver WHERE id=?',(issue['id'],)).fetchone();rc=c.execute(
                'SELECT * FROM delivery_receipts WHERE id=?',(issue['id'],)).fetchone()
            ck(e and r and rc and e['status']=='ACKED' and e['ack']==1 and
               e['label']==r['label']==issue['label'] and e['epoch']==r['epoch']==issue['epoch'] and
               e['coord']==issue['coord'] and e['cert_id']==issue['cert_id'],
               'DURABLE_RECEIVER_'+issue['id'])
            payload={k:(json.loads(e[k]) if k=='coord' else e[k]) for k in
                     ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
            ck(rc['payload']==js(payload) and rc['sha256']==dg(payload),'RECEIVER_RECEIPT_'+issue['id'])
        audits=[dict(r) for r in c.execute('SELECT * FROM w_audits ORDER BY rowid')]
        ck([x['issue_id'] for x in audits]==[x['id'] for x in issues] and
           [x['decision'] for x in audits]==['ACTIVE','OFF_MISMATCH','ACTIVE'] and
           [x['matched'] for x in audits]==[1,0,1],'MATCH_MISMATCH_RECOVERY')
        for x in audits:
            row=by_id[x['id']];issue=next(i for i in issues if i['id']==x['issue_id'])
            ck(x['receipt_sha']==row['receipt_sha'] and x['observed']==row['label'] and
               x['expected']==issue['label'] and x['epoch']==issue['epoch'],
               'PHYSICAL_POST_ISSUE_AUDIT_'+x['id'])
            ck(row['coord']==issue['coord'] and x['old_policy_sha']==dg(POLICY) and
               x['observed_policy_sha']==row['policy_sha'],'POST_PAID_SAME_POINT')
        ck(audits[1]['observed']=='DENY' and audits[1]['observed_policy_sha']==dg(BAD) and
           audits[0]['observed_policy_sha']==audits[2]['observed_policy_sha']==dg(POLICY),
           'POLICY_DRIFT_DISTINCT')
        switch=c.execute("SELECT seq FROM events WHERE op='W_CONTROLLED_FAULT_SWITCH'").fetchone()[0]
        issue_b=c.execute("SELECT seq FROM events WHERE op='W_ISSUE_ISSUED' AND rid='W:ISSUE_B'").fetchone()[0]
        audited_b=c.execute("SELECT seq FROM events WHERE op='W_AUDIT_BEGIN' AND rid='W:AUDIT:W:ISSUE_B'").fetchone()[0]
        committed_b=c.execute("SELECT seq FROM events WHERE op='Q_ACK_COMMITTED' AND rid='W:ISSUE_B'").fetchone()[0]
        ck(issue_b<committed_b<switch<audited_b,'REAL_FAULT_ORDER_AFTER_DELIVERY')
        before_req=json.loads(by_id['W:AUDIT:W:ISSUE_A']['receipt_json'])['request']
        after_req=json.loads(by_id['W:AUDIT:W:ISSUE_B']['receipt_json'])['request']
        ck(before_req['node_version']==after_req['node_version'] and
           before_req['execution_context']==after_req['execution_context'],
           'SAME_ADVERTISED_VERSION_AND_CONTEXT')
        mismatch=next(x for x in c.execute("SELECT seq FROM events WHERE op='W_AUDIT_OFF_MISMATCH'")).__getitem__(0)
        repair=next(x for x in c.execute("SELECT seq FROM events WHERE op='W_RESTORED_REQUALIFIED'")).__getitem__(0)
        ck(mismatch<repair and c.execute("SELECT count(*) FROM events WHERE op='W_ISSUE_DENIED' AND seq>? AND seq<?",
            (mismatch,repair)).fetchone()[0]>=1,'OFF_BLOCKS_REUSE')
        recovery=dict(c.execute('SELECT * FROM w_recoveries').fetchone())
        ck(recovery['id']=='W:RECOVER' and recovery['old_cert_id']==versions[0]['id'] and
           recovery['new_cert_id']==versions[1]['id'] and recovery['mismatch_audit_id']==audits[1]['id'] and
           recovery['fresh_source_id']=='W:SOURCE_2' and
           json.loads(recovery['validation_json'])==['W:VALIDATE_2_A','W:VALIDATE_2_D'],
           'SCOPED_RECOVERY_PROVENANCE')
        recovery_scope=json.loads(recovery['scope_json'])
        ck(recovery_scope['fresh_epoch']==ep2 and recovery_scope['old_policy_drift'] is True and
           recovery_scope['policy_restored']==dg(POLICY),'RECOVERY_RESTORES_NOT_LEARNS_NEW_POLICY')
        ck(by_id['W:VALIDATE_2_A']['label']=='ALLOW' and by_id['W:VALIDATE_2_D']['label']=='DENY',
           'TWO_FRESH_PAID_VALIDATIONS')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==rep['original_receiver_effects']+3 and
           [list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==load(work/'PRE_RECOVERY_PREFIX.json')['control_before'],
           'CONTROL_TENANT_AND_RECEIVER_COUNT')
        ck(c.execute('SELECT count(*) FROM effects WHERE status="PENDING" AND tenant="MESH_2"').fetchone()[0]==0,
           'NO_ORPHAN_PENDING_ISSUES')
        return {'status':'PASS_INDEPENDENT_OFFLINE_C5W','baseline_c5v_status':'PASS','native_physical_origins':8,
          'independent_edmonds_karp':8,'physical_opaque_http_events':8,
          'additional_receiver_effects':3,'policy_mismatch_audits':1,
          'new_certificates_after_restoration':1,'mathematical_region_points':27,
          'restored_contract_not_new_policy_learned':True,
          'two_separate_real_service_processes':True,'original_causal_prefix_unchanged':True,
          'single_sqlite_ledger':True,'untrusted_remote_attestation':False,
          'graph_http_events':http_counts}
    finally:c.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
    a=p.parse_args();print(js(audit(a.work,a.code)))
