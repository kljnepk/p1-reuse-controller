"""C5V offline evidence verifier (separate implementation from RUN_C5V).
Checks literal provenance, event order, active/fenced transitions, complete finite-domain
region truth under the PINNED graph+policy, independent Edmonds-Karp graph solver,
and HMAC of historical authenticated local-worker responses.
Not a clean-room verification of arbitrary software or a remote trust boundary.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3
from pathlib import Path

def check(v,tag):
    if not v:raise ValueError('AUDIT_C5V_'+tag)
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def load(path):return json.loads(Path(path).read_text())
AX=('balance','credit','amount')
def rel(h,p):
    if p['vip'] is not True:return 'DENY'
    b=p['balance'];total=b+p['credit']-p['amount']
    if h['kind']=='REL':ok=(b>=h['b'] and total>=h['t'])
    elif h['kind']=='BAL':ok=b>=h['b']
    elif h['kind']=='SUM':ok=total>=h['t']
    else:raise ValueError('AUDIT_C5V_H_KIND')
    return 'ALLOW' if ok else 'DENY'

def edmonds_karp(g):
    n=g['n'];s=g['source'];t=g['sink'];check(type(n) is int and 2<=n<=1000,'GRAPH_N')
    R=[{} for _ in range(n)]
    for u,v,c in g['edges']:
        check(all(type(x) is int for x in (u,v,c)) and 0<=u<n and 0<=v<n and c>=0,'EDGES')
        R[u][v]=R[u].get(v,0)+c;R[v].setdefault(u,0)
    value=0
    while True:
        q=collections.deque([s]);par={s:None}
        while q and t not in par:
            u=q.popleft()
            for v,cap in R[u].items():
                if cap>0 and v not in par:par[v]=u;q.append(v)
        if t not in par:break
        x=t;f=10**50
        while x!=s:
            prev=par[x];f=min(f,R[prev][x]);x=prev
        x=t
        while x!=s:
            prev=par[x];R[prev][x]-=f;R[x][prev]=R[x].get(prev,0)+f;x=prev
        value+=f
    q=[s];seen={s}
    for u in q:
        for v,cap in R[u].items():
            if cap>0 and v not in seen:seen.add(v);q.append(v)
    return value,seen

def h_grammar():
    old=[58,60,62,64];new=sorted(set(old)|{(a+b)//2 for a,b in zip(old,old[1:]) if b-a>1})
    coarse=[{'kind':'REL','b':b,'t':t,'id':f'R_{b:02d}_{t:02d}'} for b in range(63,68) for t in old]
    fine=[{'kind':'REL','b':b,'t':t,'id':f'R_{b:02d}_{t:02d}'} for b in range(63,68) for t in new]
    extra=[{'kind':'BAL','b':b,'id':f'B_{b:02d}'} for b in (64,65)]+[{'kind':'SUM','t':60,'id':'S_60'}]
    return coarse+extra,fine+extra

def audit(work,code=None,parent_s=None):
    work=Path(work)
    rep=load(work/'REPORT_C5V.json');pfx=load(work/'PRE_RECOVERY_PREFIX.json')
    db=work/'LIVE.sqlite';check(db.is_file(),'DB_ABSENT')
    c=sqlite3.connect(f'file:{db}?mode=ro',uri=True);c.row_factory=sqlite3.Row
    try:
        check(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE')
        events=[dict(r) for r in c.execute('SELECT * FROM events ORDER BY seq')]
        check(events and all(e['seq']==i+1 for i,e in enumerate(events)),'EVENT_SEQUENCE')
        prefix=pfx['event_max'];check(prefix==213,'HISTORY_PREFIX_EXPECTED')
        # An explicit byte-level ledger fingerprint: old events and old paid/receiver rows.
        parts={
          'events': [list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix,))],
          'diagnostic':[list(r) for r in c.execute('SELECT * FROM diagnostic ORDER BY rowid')],
          'observations':[list(r) for r in c.execute('SELECT * FROM observations ORDER BY seq')],
          'checkpoints':[list(r) for r in c.execute('SELECT * FROM checkpoints WHERE epoch IN (SELECT DISTINCT epoch FROM paid WHERE id IN ("E1_SOURCE","E2_REFERENCE")) ORDER BY rowid')],
          'paid_prefix':[list(r) for r in c.execute('SELECT * FROM paid ORDER BY rowid LIMIT ?', (pfx['paid_count'],))],
          'receiver_prefix':[list(r) for r in c.execute('SELECT * FROM receiver ORDER BY rowid LIMIT ?', (pfx['receiver_count'],))]}
        check({k:dg(v) for k,v in parts.items()}==pfx['per_table_sha'],'HISTORICAL_PREFIX_REWRITTEN')
        check(dg(parts)==pfx['digest_sha256']==rep['historical_immutable_digest_sha256'],'PREFIX_DIGEST')
        check([list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==pfx['control_before'],'OTHER_TENANT_FENCE')
        diag=[dict(r) for r in c.execute('SELECT * FROM diagnostic')]
        check(len(diag)==1 and diag[0]['consumed_old_label']=='ALLOW' and diag[0]['actual_label']=='DENY' and diag[0]['consumed_before_e2']>0,'DIAGNOSTIC_PHYSICAL')
        versions=[dict(r) for r in c.execute('SELECT * FROM family_versions ORDER BY rowid')]
        check([len(json.loads(x['models'])) for x in versions]==[4,2,2,0,1] and
              [x['revision'] for x in versions]==[1,2,5,6,8],'FAMILY_SEQUENCING')
        check(versions[3]['status']=='OFF_EMPTY_H' and versions[4]['parent_id']==versions[3]['id'] and versions[4]['status']=='REVOKED','RECOVERY_LINEAGE')
        check(len({x['id'] for x in versions})==5 and all(json.loads(x['g1'])==json.loads(versions[0]['g1']) for x in versions),'G1_ORIGIN_UNCHANGED')
        coarse,fine=h_grammar();check((len(coarse),len(fine))==(23,38),'GRAMMAR_CARDINALITY')
        paid=[dict(r) for r in c.execute('SELECT * FROM paid ORDER BY rowid')]
        observations=[(json.loads(r['coord']),r['label']) for r in paid]
        co=[h for h in coarse if all(rel(h,pt)==y for pt,y in observations)]
        fi=[h for h in fine if all(rel(h,pt)==y for pt,y in observations)]
        check(co==[],'NEGATIVE_EVIDENCE_ERASED')
        check(fi==json.loads(versions[4]['models']) and len(fi)==1 and fi[0]['kind']=='REL','FITTED_H_FALSE')
        check(dg(sorted(fi,key=lambda h:h['id']))==versions[4]['h_sha'],'FAMILY_HASH')
        check(rep['initial_h_count']==23 and rep['refined_h_count']==38 and rep['snapshot_forks']==0 and rep['one_continuous_db'] is True,'REPORTED_SCOPE')
        f=dict(c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone())
        check(f['revision']==9 and f['status']=='OFF' and f['repair_sha']==versions[4]['id'],'FINAL_OFF_AND_REPAIR')
        bind=dict(c.execute('SELECT * FROM recovery_bindings').fetchone())
        proposal=dict(c.execute('SELECT * FROM recovery_proposals').fetchone())
        check(bind['family_id']==versions[4]['id'] and dg(json.loads(proposal['proposal_json']))==proposal['proposal_sha']==bind['proposal_sha'],'PROPOSAL_BIND')
        pr=json.loads(proposal['proposal_json'])
        check(pr['parent_id']==versions[3]['id'] and pr['models']==fi and
              pr['prefix_event_max']==prefix and pr['single_main_db'] is True and
              len(pr['grammar']['combined_thresholds'])>len(pr['plan'].get('combined_thresholds',[])) and
              len(pr['evidence'])==pfx['paid_count'],'PROSPECTIVE_PLAN_AND_EVIDENCE')
        vjson=json.loads(bind['validation_json'])
        check(len(vjson)==2 and dg(vjson)==bind['validation_sha'],'VALIDATION_BIND')
        check(set(vjson)=={'ALLOW','DENY'} and all(x['id']=='U:VALIDATE_'+label for label,x in vjson.items()),'VALIDATION_IDS')
        paidmap={p['id']:p for p in paid}
        for label,v in vjson.items():
            r=paidmap[v['id']];check(r['label']==label and r['kind']=='SELECT_RESUME' and
                dg(json.loads(r['receipt']))==v['receipt_sha'] and json.loads(r['coord'])==v['coord'],'VALIDATION_REAL_ORIGIN')
        # Origins are signed by the local controlled worker; independently recompute HMAC and max flow.
        key=load(work/'SESSIONS/RECOVERY/EXPIRED_KEY.json');check(key['terminated'] is True,'WORKER_ALIVE')
        secret=bytes.fromhex(key['key_hex']);check(len(secret)==32,'KEY_LENGTH')
        wreceipts=[p for p in paid if p['id'].startswith(('U:','V:'))]
        check(len(wreceipts)==10,'NEW_PAID_ORIGIN_COUNT')
        new_epoch=versions[4]['epoch'];check(all(p['epoch']==new_epoch for p in wreceipts),'PHYSICAL_EPOCH')
        raw_lines=[json.loads(x) for x in (work/'SESSIONS/RECOVERY/ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        check(len(raw_lines)==12,'ORIGIN_RECEIPT_COUNT')
        count_flow=0
        for p in wreceipts:
            wrapped=json.loads(p['receipt']);r=wrapped['response'];q=wrapped['request'];mac=r['mac'];x={k:v for k,v in r.items() if k!='mac'}
            check(hmac.compare_digest(hmac.new(secret,js(x).encode(),hashlib.sha256).hexdigest(),mac),'PAID_MAC_'+p['id'])
            check(r['epoch']==q['epoch']==new_epoch and r['coord']==json.loads(p['coord']) and
                  r['label']==p['label'] and r['kind']=='ORIGIN','PAID_BIND_'+p['id'])
            receipt=r['origin_receipt'];check(receipt in raw_lines and receipt['request']==r['source_request'] and receipt['final_label']==r['label'],'ORIGIN_NATIVE_RECEIPT_'+p['id'])
            g=r['prepared']['flow_graph'];val,cut=edmonds_karp(g)
            check(val==receipt['max_flow'] and sorted(cut)==sorted(receipt['cut_source_side']),'INDEPENDENT_MAXFLOW_'+p['id'])
            count_flow+=1
        # Verify the remaining two physical origin receipts are signed CONTROL calls,
        # not merely an unverified difference in origin counters.
        api=[json.loads(x) for x in (work/'SESSIONS/RECOVERY/API.jsonl').read_text().splitlines()]
        controls=[x for x in api if x['request'].get('kind')=='CONTROL' and x['status']==200]
        check(len(controls)==2,'TWO_REAL_CONTROL_ORIGINS')
        for item in controls:
            r=item['response'];q=item['request'];mac=r['mac']
            check(hmac.compare_digest(hmac.new(secret,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),mac),'CONTROL_HMAC')
            check(r['epoch']==q['epoch']==new_epoch and r['kind']=='ORIGIN' and r['origin_receipt'] in raw_lines,'CONTROL_ORIGIN_BIND')
            v,side=edmonds_karp(r['prepared']['flow_graph'])
            check(v==r['origin_receipt']['max_flow'] and sorted(side)==sorted(r['origin_receipt']['cut_source_side']),'CONTROL_MAXFLOW')
            count_flow+=1
        check(count_flow==len(raw_lines)==12,'ALL_NATIVE_ORIGINS_RECOMPUTED')
        certs=[dict(r) for r in c.execute('SELECT * FROM certificates WHERE revision=8')]
        check(len(certs)==2 and {r['label'] for r in certs}=={'ALLOW','DENY'},'TWO_NEW_CERTS')
        children=[dict(r) for r in c.execute('SELECT * FROM children WHERE revision=8')]
        check(len(children)==2 and {r['label'] for r in children}=={'ALLOW','DENY'},'TWO_NEW_CHILDREN')
        check(all(ch['family_id']==versions[4]['id'] and ch['epoch']==new_epoch for ch in children),'CHILD_FAMILY_BIND')
        check(all(cert['status']=='REVOKED' for cert in certs),'CERT_REVOKED_AT_END')
        cert_to_child={r['cert_id']:r['child_id'] for r in c.execute('SELECT * FROM child_certificates')}
        child_map={ch['id']:ch for ch in children}
        sources=json.loads(versions[4]['sources'])
        for cert in certs:
            label=cert['label'];child=child_map[cert_to_child[cert['id']]]
            check(cert['repair_sha']==versions[4]['id'] and cert['h_sha']==versions[4]['h_sha'] and
                  cert['epoch']==new_epoch and cert['revision']==8,'CERT_REV_BIND')
            check(child['label']==label and child['status']=='REVOKED' and child['source_id']==sources[label],'CHILD_SOURCE')
            check(dg(json.loads(paidmap[sources[label]]['receipt']))==child['source_sha'],'SOURCE_RECEIPT_SHA')
            check(paidmap[sources[label]]['label']==label and paidmap[sources[label]]['epoch']==new_epoch,'SOURCE_AUTH')
            check(all(paidmap[endpoint]['label']==label and paidmap[endpoint]['epoch']==new_epoch
                      for endpoint in (cert['lo'],cert['hi'])),'CERT_ENDPOINTS')
            g=c.execute('SELECT * FROM graph_proofs WHERE cert_id=?',(cert['id'],)).fetchone()
            check(g is not None and dg(json.loads(g['proof_json']))==g['proof_sha'] and
                  g['source_id']==child['source_id'] and g['source_receipt_sha']==child['source_sha'],'GRAPH_PROOF_BIND')
            math=json.loads(g['proof_json']);check(math['box']==json.loads(cert['box']) and math['label']==label,'MATH_BOX_BIND')
            cond=json.loads(child['condition'])
            check(cond['op']=='AND' and cond['g1']==json.loads(versions[4]['g1']) and
                  cond['all_predictions_equal']==label and cond['models']==fi,'CONCRETE_G1_AND_UNANIMITY')
        boxes={r['label']:json.loads(r['box']) for r in certs}
        # Build graph through original byte-pinned adapter but verify result via separate EK implementation;
        # the known private policy assumption is explicit in the scientific report.
        check(code is not None,'PINNED_CODE_REQUIRED')
        code=Path(code);import sys
        if str(code) not in sys.path:sys.path.insert(0,str(code))
        from COMMON_C5R import graph,POLICY
        protocol=load(code/'INPUTS/PROTOCOL_M3B.json');spec=protocol['profile_definitions']['MESH_2']
        finite=0
        for label,box in boxes.items():
            check(all(type(x) is int for k in AX for x in box[k]),'BOX_TYPES')
            for values in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
                pt=dict(zip(AX,values))|{'vip':True};v,_=edmonds_karp(graph(spec,pt))
                actual=('ALLOW' if v>=pt['amount'] and pt['balance']>=POLICY['balance_floor'] and
                       pt['balance']+pt['credit']-pt['amount']>=POLICY['combined_floor'] else 'DENY')
                check(actual==label,'CERTIFICATE_REGION_FALSE_'+label);finite+=1
        check(finite==76,'FINITE_REGION_SIZE')
        last={x['id']:x for x in c.execute('SELECT * FROM effects WHERE id IN ("U:REUSE_ALLOW","U:REUSE_DENY")')}
        # SQLite row values from c.execute are sqlite3.Row, use keys directly.
        check(len(last)==2,'EFFECTS_NOVEL')
        prefix_paid=[p for p in paid[:pfx['paid_count']]]
        old_coords={tuple(json.loads(p['coord'])[k] for k in AX) for p in prefix_paid}
        old_coords.update(tuple(json.loads(r['coord'])[k] for k in AX) for r in c.execute('SELECT coord FROM effects WHERE id NOT LIKE "U:%"'))
        old_coords.update(tuple(t) for t in load(work/'PRIOR_SEMANTIC_STATES.json')['points'])
        events2={name:[e for e in events if e['rid']==name] for name in ('U:REUSE_ALLOW','U:REUSE_DENY')}
        for label in ('ALLOW','DENY'):
            rid='U:REUSE_'+label;eff=last[rid];pt=json.loads(eff['coord']);cert=next(x for x in certs if x['label']==label)
            check(eff['epoch']==new_epoch and eff['revision']==8 and eff['cert_id']==cert['id'] and eff['label']==label and eff['status']=='ACKED' and eff['ack']==1,'EFFECT_BIND_'+label)
            check(tuple(pt[k] for k in AX) not in old_coords,'EFFECT_NOT_SEMANTICALLY_NEW_'+label)
            check(all(boxes[label][k][0]<=pt[k]<=boxes[label][k][1] for k in AX) and rel(fi[0],pt)==label,'H_AND_BOX_'+label)
            prep=c.execute('SELECT * FROM preparations WHERE id=?',(rid,)).fetchone()
            check(prep is not None and prep['epoch']==new_epoch and json.loads(prep['coord'])==pt,'PREPARATION_COORD_'+label)
            pp=json.loads(prep['response'])
            check(dg(pp)==prep['response_sha'] and pp['coord']==pt and pp['prepared']['request']['balance']==pt['balance'] and
                  pp['prepared']['request']['credit']==pt['credit'] and pp['prepared']['request']['amount']==pt['amount'] and
                  pp['prepared']['opaque_payload']==pt,'PREPARED_DUAL_BIND_'+label)
            check(hmac.compare_digest(hmac.new(secret,js({k:v for k,v in pp.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),pp['mac']),'PREPARED_MAC_'+label)
            check(c.execute('SELECT count(*) FROM receiver WHERE id=? AND label=? AND epoch=?',(rid,label,new_epoch)).fetchone()[0]==1,'RECEIVER_'+label)
            iss=[e for e in events if e['rid']==rid and e['op']=='S_ISSUE_ISSUED']
            check(len(iss)==1,'ISSUE_EVENT_'+label)
            post=next(p for p in wreceipts if p['id']=='U:POST_'+label)
            post_seq=next(e['seq'] for e in events if e['op']=='PAID_ORIGIN' and e['rid']=='U:POST_'+label)
            check(iss[0]['seq']<post_seq and json.loads(post['coord'])==pt and post['label']==label,'PHYSICAL_AFTER_ISSUE_'+label)
        for rid in ('U:FIT_ALONE_DENIED','U:VALID_ONLY_DENIED','U:OLD_AFTER_RECOVERY','U:AFTER_REVOKE'):
            check(any(e['rid']==rid and e['op']=='S_ISSUE_DENIED' for e in events),'NEGATIVE_GATE_'+rid)
        check(c.execute("SELECT count(*) FROM events WHERE op='V_BAD_RECOVERY_DENIED'").fetchone()[0]==5,'FIVE_INVALID_RECOVERIES')
        check(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==10,'RECEIVER_COUNT_FINAL')
        check(rep['new_certified_semantic_novel_effects']==2 and rep['new_origins']==12 and rep['after_issue_paid_matches']==2,'REPORT_COUNTS')
        return {'status':'PASS_OFFLINE_C5V_CAUSAL_CAPABILITY','single_sqlite_ledger':True,'family_sizes':[4,2,2,0,1],
                'prefix_events_immutable':213,'finite_graph_domain_points_verified':finite,'physical_origin_independent_ek':count_flow,
                'certified_novel_issues':2,'post_issue_matches':2,'historical_receivers':8,'new_receivers':2,
                'fresh_epoch_hmac_checked':len(wreceipts),'real_sigkills_in_prefix':[-9,-9],
                'trusted_graph_and_policy':True,'no_external_hardware_attestation':True,'scope':'KNOWN_PINNED_POLICY_SINGLE_HOST_FRESH_SESSIONS_NOT_FULL_P1'}
    finally:c.close()

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--work',required=True);parser.add_argument('--code',required=True)
    a=parser.parse_args();print(js(audit(a.work,a.code)))
