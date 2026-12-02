"""C6J 26 physical-evidence falsification tests on isolated workspace copies.
A rejection counts only when AUDIT_C6J itself says AUDIT_C6J_..., never from
an unrelated SQLite/Python exception. Coherent rehashes included.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6J import audit,js,dg

def replace(c,table,col,where,value):
    old=c.execute(f'SELECT {col} FROM {table} WHERE {where}').fetchone()
    if old is None:raise RuntimeError('NEGATIVE_MISSING_'+table+'_'+where)
    if old[0]==value:raise RuntimeError('NEGATIVE_NOOP_'+table+'_'+where)
    c.execute(f'UPDATE {table} SET {col}=? WHERE {where}',(value,))
    if c.execute('SELECT changes()').fetchone()[0]!=1:raise RuntimeError('NEGATIVE_NOT_SINGLE_'+table)

def change_json(c,table,col,where,mut,rehash=None):
    data=json.loads(c.execute(f'SELECT {col} FROM {table} WHERE {where}').fetchone()[0]);mut(data)
    replace(c,table,col,where,js(data))
    if rehash:replace(c,table,rehash,where,dg(data))

def mutate(c,w,name):
    if name=='MONITOR_CANARY_LABEL':replace(c,'paid','label',"id='C6J:MONITOR:POST'",'ALLOW')
    elif name=='MONITOR_RECEIPT_REHASH':
        change_json(c,'paid','receipt',"id='C6J:MONITOR:POST'",lambda x:x.update(label='ALLOW'),'receipt_sha')
    elif name=='MONITOR_STATUS':replace(c,'blind_monitor','state',"ticket='C6J:POST_BATCH'",'PASS')
    elif name=='MONITOR_SOURCE':replace(c,'blind_monitor','physical_id',"ticket='C6J:POST_BATCH'",'C6J:MONITOR:PRE')
    elif name=='MONITOR_TIMESTAMP':replace(c,'blind_monitor','observation_event',"ticket='C6J:POST_BATCH'",0)
    elif name=='MONITOR_EXPECTED':replace(c,'blind_monitor','expected',"ticket='C6J:POST_BATCH'",'DENY')
    elif name=='MONITOR_REVISION':replace(c,'blind_monitor','revision',"ticket='C6J:REV3_BATCH'",1)
    elif name=='GUARD_DENIAL_ID':replace(c,'blind_denial','id',"id='C6J:OLD:PENDING'",'C6J:OLD:ACKED')
    elif name=='OLD_PENDING_REOPEN':replace(c,'issues','status',"id='C6J:OLD:PENDING'",'ACKED')
    elif name=='JOIN_CERT_REOPEN':replace(c,'certificates','status',"id='C6D:JOINT:1:ALLOW'",'ACTIVE')
    elif name=='PARENT_GLOBAL_FREEZE':replace(c,'certificates','status',"id='C6D:SQL:2:ALLOW'",'ACTIVE')
    elif name=='REV3_MODEL_REHASH':
        row="domain='JOINT' AND revision=3";ms=json.loads(c.execute(f'SELECT models FROM family WHERE {row}').fetchone()[0]);ms[0]['threshold']=27;replace(c,'family','models',row,js(ms))
    elif name=='REV3_EVIDENCE':
        row="domain='JOINT' AND revision=3";x=json.loads(c.execute(f'SELECT evidence FROM family WHERE {row}').fetchone()[0]);x.remove('C6J:MONITOR:POST');replace(c,'family','evidence',row,js(x))
    elif name=='REV3_PARENT':replace(c,'family','parent',"domain='JOINT' AND revision=3",1)
    elif name=='CERT_BOX_RESEAL':
        row="id='C6D:JOINT:3:ALLOW'"
        box=json.loads(c.execute(f'SELECT box FROM certificates WHERE {row}').fetchone()[0]);box['graph']['credit']=[28,29]
        replace(c,'certificates','box',row,js(box))
        pf=json.loads(c.execute(f'SELECT proof FROM certificates WHERE {row}').fetchone()[0]);pf['box']=box;replace(c,'certificates','proof',row,js(pf))
    elif name=='CHILD_SOURCE':replace(c,'blind_route','source',"id='C6J:REV3:DENY'",'C6J:OLD:E1')
    elif name=='RECEIVER_RESEAL':
        row="id='C6J:REV3:ALLOW'";issue=c.execute('SELECT revision,epoch,coord,certificate FROM issues WHERE id=?',('C6J:REV3:ALLOW',)).fetchone()
        v={'id':'C6J:REV3:ALLOW','domain':'JOINT','revision':issue[0],'epoch':issue[1],'label':'DENY','coord':json.loads(issue[2]),'cert':issue[3]}
        replace(c,'receiver','label',row,'DENY');replace(c,'receiver','receipt_sha',row,dg(v))
    elif name=='ADMIN_FALSE_PHASE_RESEAL':
        p=w/'ADMIN_HIDDEN_C6J.json';v=json.loads(p.read_text());v['reply']['phase']=0;p.write_text(js(v)+'\n')
    elif name=='JOIN_SIGNED_CANARY':
        # Recompute only the recorded digest; no access to physical HMAC secret.
        p=w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl';lines=p.read_text().splitlines()
        for i,v in enumerate(lines):
            x=json.loads(v)
            if x['id']=='C6J:MONITOR:POST':x['join_receipt']['label']='ALLOW';lines[i]=js(x);break
        p.write_text('\n'.join(lines)+'\n')
    elif name=='FULL_SIGNED_FORGERY':
        # Simulated compromised expired local key: reseal the physical JOIN HMAC,
        # raw HTTP, source records, materialized row, authority receipt and
        # (fully recomputed) authority event chain. A mathematical audit must
        # STILL reject a false signed label, independent of the signature.
        rid='C6J:MONITOR:POST'
        key=bytes.fromhex(json.loads((w/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
        rcpath=w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl'
        arr=[json.loads(line) for line in rcpath.read_text().splitlines()]
        i=next(i for i,item in enumerate(arr) if item['id']==rid)
        rec=arr[i];receipt=rec['join_receipt'];receipt['label']='ALLOW'
        receipt['mac']=hmac.new(key,js({k:v for k,v in receipt.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
        rec['label']='ALLOW';arr[i]=rec
        rcpath.write_text('\n'.join(js(x) for x in arr)+'\n')
        trace=w/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl'
        traces=[json.loads(x) for x in trace.read_text().splitlines()]
        wire=next(t for t in traces if t['op']=='/join' and t['request']['id']==rid)
        wire['response']=receipt
        trace.write_text('\n'.join(js(t) for t in traces)+'\n')
        con=sqlite3.connect(w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
        try:
            con.execute('UPDATE physical SET label=?,receipt_sha=? WHERE request_id=?',('ALLOW',dg(receipt),rid));con.commit()
        finally:con.close()
        replace(c,'paid','label',"id='C6J:MONITOR:POST'",'ALLOW')
        replace(c,'paid','receipt',"id='C6J:MONITOR:POST'",js(rec))
        replace(c,'paid','receipt_sha',"id='C6J:MONITOR:POST'",dg(rec))
        replace(c,'blind_monitor','actual',"ticket='C6J:POST_BATCH'",'ALLOW')
        replace(c,'blind_monitor','receipt_sha',"ticket='C6J:POST_BATCH'",dg(rec))
        replace(c,'blind_monitor','state',"ticket='C6J:POST_BATCH'",'PASS')
        for eid,op,payload in c.execute('SELECT seq,op,payload FROM events ORDER BY seq').fetchall():
            x=json.loads(payload);changed=False
            if op=='PAID' and x.get('id')==rid:
                x['label']='ALLOW';x['receipt_sha']=dg(rec);changed=True
            if op=='BLIND_MONITOR_OBSERVED' and x.get('physical_id')==rid:
                x['label']='ALLOW';x['receipt_sha']=dg(rec);x['match']=True;changed=True
            if changed:c.execute('UPDATE events SET payload=? WHERE seq=?',(js(x),eid))
        prev='0'*64
        for eid,d,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
            h=dg({'domain':d,'op':op,'payload':json.loads(payload),'prev':prev})
            c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,eid));prev=h
    elif name=='SQL_ACTUAL_ROW':
        con=sqlite3.connect(w/'LIVE_SQL/SQL_ORIGIN.sqlite')
        try:
            con.execute('UPDATE origin_calls SET decision=? WHERE request_id=?',('DENY','JOIN-S:C6J:OLD:E1'));con.commit()
        finally:con.close()
    elif name=='GRAPH_SOURCE_WIRE':
        p=w/'LIVE_GRAPH/GRAPH_RECORDS.jsonl';lines=p.read_text().splitlines();x=json.loads(lines[0]);x['label']='DENY';lines[0]=js(x);p.write_text('\n'.join(lines)+'\n')
    elif name=='JOIN_PHYSICAL_SQL':
        con=sqlite3.connect(w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
        try:
            con.execute('UPDATE physical SET phase=0 WHERE request_id=?',('C6J:MONITOR:POST',));con.commit()
        finally:con.close()
    elif name=='CHALLENGE_GRID_RESEAL':
        row="id='C6J:GRID'";p=json.loads(c.execute(f'SELECT payload FROM blind_case WHERE {row}').fetchone()[0]);p['grid'][0]['sql']['locked']=2;p['sha']=dg(p['grid']);replace(c,'blind_case','payload',row,js(p))
    elif name=='CHALLENGE_LABELED':replace(c,'paid','label',"id='C6J:CHALLENGE:0'",'ALLOW')
    elif name=='EVENT_FULL_REHASH':
        row=c.execute("SELECT seq,payload FROM events WHERE op='BLIND_SCOPED_QUARANTINE'").fetchone();v=json.loads(row[1]);v['certs_revoked']=2
        replace(c,'events','payload',f'seq={row[0]}',js(v))
        prev='0'*64
        for seq,d,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
            h=dg({'domain':d,'op':op,'payload':json.loads(payload),'prev':prev})
            c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,seq));prev=h
    elif name=='SOURCE_SERVICE_TAMPER':
        p=w/'LIVE_JOIN/JOIN_EXPIRED_C6G.json';v=json.loads(p.read_text());v['expired_key_hex']='0'*64;p.write_text(js(v)+'\n')
    else:raise RuntimeError('UNKNOWN_NEGATIVE_'+name)

NAMES=['MONITOR_CANARY_LABEL','MONITOR_RECEIPT_REHASH','MONITOR_STATUS','MONITOR_SOURCE',
       'MONITOR_TIMESTAMP','MONITOR_EXPECTED','MONITOR_REVISION','GUARD_DENIAL_ID','OLD_PENDING_REOPEN',
       'JOIN_CERT_REOPEN','PARENT_GLOBAL_FREEZE','REV3_MODEL_REHASH','REV3_EVIDENCE','REV3_PARENT',
       'CERT_BOX_RESEAL','CHILD_SOURCE','RECEIVER_RESEAL','ADMIN_FALSE_PHASE_RESEAL',
       'JOIN_SIGNED_CANARY','FULL_SIGNED_FORGERY','SQL_ACTUAL_ROW','GRAPH_SOURCE_WIRE','JOIN_PHYSICAL_SQL',
       'CHALLENGE_GRID_RESEAL','CHALLENGE_LABELED','EVENT_FULL_REHASH','SOURCE_SERVICE_TAMPER']
REHASH={'MONITOR_RECEIPT_REHASH','REV3_MODEL_REHASH','CERT_BOX_RESEAL','RECEIVER_RESEAL','CHALLENGE_GRID_RESEAL','EVENT_FULL_REHASH','FULL_SIGNED_FORGERY'}

def run(work,code):
    work=Path(work);code=Path(code);audit(work,code,deep=True)
    result=[]
    with tempfile.TemporaryDirectory(prefix='C6J_FALSIFICATION_') as temp:
        for i,n in enumerate(NAMES):
            copy=Path(temp)/str(i);shutil.copytree(work,copy)
            before={p.relative_to(copy):hashlib.sha256(p.read_bytes()).hexdigest() for p in copy.rglob('*') if p.is_file()}
            c=sqlite3.connect(copy/'UNIFIED_C6J.sqlite')
            try:mutate(c,copy,n);c.commit()
            finally:c.close()
            after={p.relative_to(copy):hashlib.sha256(p.read_bytes()).hexdigest() for p in copy.rglob('*') if p.is_file()}
            if before==after:raise AssertionError('C6J_NEGATIVE_NO_EFFECT_'+n)
            try:audit(copy,code,deep=False)
            except AssertionError as ex:
                if not str(ex).startswith('AUDIT_C6J_'):raise
                result.append({'name':n,'rejected':True,'cause':str(ex),'rehash':n in REHASH})
            else:raise AssertionError('C6J_NEGATIVE_FALSE_PASS_'+n)
    assert len(result)==27 and sum(r['rehash'] for r in result)==7
    summary={'status':'PASS_C6J_SEMANTIC_FALSIFICATIONS','count':27,'rehashed':7,'cases':result}
    (work/'NEGATIVE_RESULT_C6J.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
    print(js({'status':summary['status'],'count':27,'rehashed':7}),flush=True)
    return summary
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    a=p.parse_args();run(a.work,a.code)
