"""Transaction-only issuer/deliverer for C5P. No worker secret, code or oracle calls.
Executed in separate OS processes; SQLite BEGIN IMMEDIATE is the commit fence.
"""
import argparse, hashlib, json, sqlite3, time
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from COMMON_C5R import G1,verify_range,bundle,graph

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def require(q,msg):
    if not q:raise ValueError('C5P_GATE_'+msg)
def dbopen(path):
    c=sqlite3.connect(str(path),timeout=25,isolation_level=None)
    c.execute('PRAGMA busy_timeout=25000')
    return c
def ev(c,op,rid,details=None):c.execute('INSERT INTO events(op,rid,detail) VALUES(?,?,?)',(op,rid,js(details or {})))
def includes(box,q):return q.get('vip') is True and all(box[k][0]<=q[k]<=box[k][1] for k in ('balance','credit','amount'))
def predict(h,q):
    return 'ALLOW' if q['vip'] is True and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t'] else 'DENY'
def step(path,role,rid,proof=None,coord=None,crash=False):
    c=dbopen(path)
    try:
        c.execute('BEGIN IMMEDIATE')
        if role=='revoke':
            f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
            if f[2]!='ACTIVE':status='ALREADY_OFF'
            else:
                c.execute("UPDATE fences SET revision=revision+1,status='OFF' WHERE tenant='MESH_2' AND revision=? AND status='ACTIVE'",(f[1],))
                require(c.execute('SELECT changes()').fetchone()[0]==1,'REVOKE_CAS')
                c.execute("UPDATE certificates SET status='REVOKED' WHERE tenant='MESH_2' AND status='ACTIVE'")
                c.execute("UPDATE effects SET status='CANCELLED' WHERE status='PENDING' AND id NOT IN (SELECT id FROM receiver)")
                status='REVOKED'
            ev(c,'REVOKE',rid,{'status':status})
        elif role=='issue':
            q=coord
            require(type(q)==dict and set(q)=={'balance','credit','amount','vip'} and all(type(q[k]) is int for k in ('balance','credit','amount')),'COORD')
            f=c.execute("SELECT epoch,revision,status,worker_sha,program_sha,h_sha,repair_sha FROM fences WHERE tenant='MESH_2'").fetchone()
            cert=c.execute('SELECT tenant,epoch,revision,label,box,lo,hi,h_sha,repair_sha,worker_sha,program_sha,status FROM certificates WHERE id=?',(proof,)).fetchone()
            old=c.execute('SELECT status,coord,cert_id FROM effects WHERE id=?',(rid,)).fetchone()
            reason=''
            if old:
                status='DUPLICATE' if old[1]==js(q) and old[2]==proof else 'DENIED'
                reason='EXISTS' if status=='DUPLICATE' else 'IDEMPOTENCY_PAYLOAD_CONFLICT'
            elif f[2]!='ACTIVE':status='DENIED';reason='FENCE_OFF'
            elif cert is None:status='DENIED';reason='NO_CERT'
            elif cert[11]!='ACTIVE':status='DENIED';reason='CERT_REVOKED'
            elif (cert[0],cert[1],cert[2])!=('MESH_2',f[0],f[1]):status='DENIED';reason='STALE_EPOCH_REV'
            elif (cert[7],cert[8],cert[9],cert[10])!=(f[5],f[6],f[3],f[4]):status='DENIED';reason='MODEL_OR_CODE_MISMATCH'
            elif not includes(G1,q):status='DENIED';reason='OUTSIDE_ORIGINAL_G1'
            elif not includes(json.loads(cert[4]),q):status='DENIED';reason='OUTSIDE_REGION'
            elif (c.execute("SELECT count(*) FROM paid WHERE epoch=? AND coord=?",(f[0],js(q))).fetchone()[0]>0):status='DENIED';reason='NOT_NOVEL'
            else:
                h=json.loads(c.execute('SELECT model FROM hypotheses WHERE id=? AND sha=?',(f[5],f[5])).fetchone()[0])
                if predict(h,q)!=cert[3]:status='DENIED';reason='H_DIFFERENCE'
                else:
                    gr=c.execute('SELECT proof_json,proof_sha,source_id,source_receipt_sha FROM graph_proofs WHERE cert_id=?',(proof,)).fetchone()
                    prep=c.execute('SELECT epoch,coord,response,response_sha FROM preparations WHERE id=?',(rid,)).fetchone()
                    accepted=False;reason='MISSING_GRAPH_OR_PREPARATION'
                    try:
                        require(gr is not None and prep is not None,'EVIDENCE_REQUIRED')
                        math=json.loads(gr[0]);require(dg(math)==gr[1],'MATH_HASH')
                        code=Path(__file__).resolve().parent;protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
                        current=bundle(code);require(current==f[4],'CODE_BIND')
                        verify_range(math,protocol,current)
                        source=c.execute('SELECT epoch,label,receipt FROM paid WHERE id=?',(gr[2],)).fetchone()
                        require(source and source[0]==f[0] and source[1]==cert[3] and dg(json.loads(source[2]))==gr[3],'SOURCE')
                        require(proof==dg({'tenant':cert[0],'epoch':cert[1],'revision':cert[2],
                            'label':cert[3],'box':json.loads(cert[4]),'lo':cert[5],'hi':cert[6],
                            'h_sha':cert[7],'repair_sha':cert[8],'worker_sha':cert[9],'program_sha':cert[10],
                            'graph_proof_sha':gr[1],'source_id':gr[2],'source_receipt_sha':gr[3],'g1_sha':dg(G1)}),'PROOF_ID')
                        pa=c.execute('SELECT id,label,receipt,coord FROM paid WHERE id IN (?,?) AND epoch=?',(cert[5],cert[6],f[0])).fetchall()
                        require(len(pa)==2 and all(x[1]==cert[3] for x in pa),'ENDPOINTS')
                        lows={x[0]:json.loads(x[2])['response'] for x in pa}
                        lr=lows[cert[5]]
                        require(lr['prepared']['flow_graph']==math['lower_graph'] and lr['origin_receipt']['edge_flows']==math['edge_flows'] and
                                lr['origin_receipt']['max_flow']==math['flow_value'],'PAID_FLOW_BIND')
                        pr=json.loads(prep[2]);require(prep[0]==f[0] and prep[1]==js(q) and prep[3]==dg(pr),'PREP_BIND')
                        require(pr['kind']=='PREPARED' and pr['epoch']==f[0] and pr['program_sha']==current and pr['coord']==q,'PREP_EPOCH')
                        actual=pr['prepared'];spec=protocol['profile_definitions']['MESH_2']
                        require(actual['flow_graph']==graph(spec,q) and actual['graph_sha256']==dg(actual['flow_graph']) and
                            all(actual['request'][k]==q[k] for k in q) and actual['request']['tenant_id']=='MESH_2','PREP_DERIVED_GRAPH')
                        require(pr['prepared_sha']==dg(actual),'PREP_HASH')
                        accepted=True
                    except (ValueError,KeyError,TypeError,IndexError):reason='INVALID_GRAPH_PROOF_OR_PREPARATION'
                    if accepted:
                        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
                            (rid,'MESH_2',f[0],f[1],proof,js(q),cert[3],'PENDING',0,f[5]))
                        status='ISSUED';reason='VERIFIED_GRAPH_AND_CURRENT_EPOCH'
                    else:status='DENIED'
            ev(c,'ISSUE_'+status,rid,{'reason':reason,'proof':proof,'coord':q})
        elif role=='deliver':
            e=c.execute('SELECT epoch,revision,label,status FROM effects WHERE id=?',(rid,)).fetchone()
            r=c.execute('SELECT epoch,label FROM receiver WHERE id=?',(rid,)).fetchone()
            if e is None:status='DENIED'
            elif r:
                require(r==(e[0],e[2]),'RECEIVER_MISMATCH')
                c.execute("UPDATE effects SET status='ACKED',ack=1 WHERE id=? AND status='PENDING'",(rid,))
                status='RECONCILED' if e[3]=='PENDING' else 'ALREADY_ACKED'
            elif e[3]!='PENDING':status='DENIED'
            else:
                f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
                if (e[0],e[1], 'ACTIVE')!=f:
                    c.execute("UPDATE effects SET status='CANCELLED' WHERE id=? AND status='PENDING'",(rid,))
                    status='DENIED'
                else:
                    c.execute('INSERT INTO receiver VALUES(?,?,?)',(rid,e[0],e[2]))
                    if not crash:c.execute("UPDATE effects SET status='ACKED',ack=1 WHERE id=?",(rid,))
                    status='RECEIVER_WRITTEN'
            ev(c,'DELIVERY_'+status,rid,{'crash_after_receiver':bool(crash)})
        else:raise ValueError('BAD_ROLE')
        c.execute('COMMIT');return status
    except:
        if c.in_transaction:c.execute('ROLLBACK')
        raise
    finally:c.close()

def main():
    p=argparse.ArgumentParser()
    for s in ('db','role','rid'):p.add_argument('--'+s,required=True)
    p.add_argument('--proof');p.add_argument('--coord');p.add_argument('--ready');p.add_argument('--go');p.add_argument('--crash',action='store_true')
    a=p.parse_args()
    if a.ready:Path(a.ready).write_text('PREFLIGHT\n')
    if a.go:
        stop=time.monotonic()+20
        while not Path(a.go).exists():
            require(time.monotonic()<stop,'TIMEOUT_BARRIER');time.sleep(.01)
    result=step(a.db,a.role,a.rid,a.proof,json.loads(a.coord) if a.coord else None,a.crash)
    print(js({'status':result}),flush=True)
if __name__=='__main__':main()
