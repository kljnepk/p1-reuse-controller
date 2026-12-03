"""Independent reference controllers; no import of the P1 controller or compiler.
VS is passive direct candidate elimination with two complementary initial regions.
Certified cache is a WHITE-BOX strong reference, not a matched-information claim.
"""
from __future__ import annotations
import json,sqlite3
from WORKLOAD_R062A import RAW,canon,sha
from REFERENCE_R062A import verify

class Database:
    def __init__(self,path):
        self.conn=sqlite3.connect(path);self.conn.execute('PRAGMA synchronous=FULL')
        self.conn.execute('CREATE TABLE data(k TEXT PRIMARY KEY, v TEXT NOT NULL)');self.conn.commit()
    def put(self,k,v):
        self.conn.execute('INSERT INTO data VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v',(k,canon(v)));self.conn.commit()
    def close(self):self.conn.close()

class Origin:
    def __init__(self,adapter,db):self.adapter,self.db=adapter,db;self.last_cert=None
    def query(self,r,index,audit=False,source=False):
        p,_,_=self.adapter.execute_to_pre_origin(r,mode=r['request_id']+'/BASELINE_PREPARE',store_checkpoints=False)
        y=self.adapter.execute_origin_from_prepared(p,mode=r['request_id']+'/BASELINE_ORIGIN')
        return dict(primary=y,delivered=y,reused=False,audited=False,basis='REAL_ORIGIN',evidence_http=len(self.adapter.client.wire))

class Exact(Origin):
    def __init__(self,*args):super().__init__(*args);self.cache={}
    def query(self,r,index,audit=False,source=False):
        key=sha({k:v for k,v in r.items() if k!='request_id'})
        if key in self.cache:
            v=self.cache[key]
            return dict(primary=v['result'],delivered=v['result'],reused=True,audited=False,basis='EXACT_KEY',
                        source_request=v['source'],key=key)
        result=super().query(r,index,audit,source);v={'source':r['request_id'],'result':result['delivered']}
        self.cache[key]=v;self.db.put(key,v);result['key']=key
        return result

class Certified(Origin):
    LIMIT=32
    def __init__(self,*args):
        super().__init__(*args);self.template=None;self.certificates=[];self.by_caps={}
    def query(self,r,index,audit=False,source=False):
        caps=(r['balance'],r['credit'] if r['vip'] else 0)
        if self.template is None:
            p,_,_=self.adapter.execute_to_pre_origin(r,mode=r['request_id']+'/CERT_CACHE_PREPARE',store_checkpoints=False)
            self.template={'request':dict(r),'stage':'context','topology':self.adapter.cfg.spec(r['tenant_id']),
                           'topology_sha256':p['topology_sha256'],'side_effect_free':True}
            self.db.put('template',self.template)
        else:
            # Retain prepared topology; no gratuitous HTTP to repeat the same work.
            self.adapter.cfg.validate_request(r)
        if caps in self.by_caps and not source:
            entry=self.by_caps[caps];value=entry['value'];label='ALLOW' if value>=r['amount'] else 'DENY'
            return dict(primary=label,delivered=label,reused=True,audited=False,basis='SAME_CAPACITY_MAXFLOW',
                        source_request=entry['source'],value=value)
        if not source:
            for entry in reversed(self.certificates):
                # Every old feasible flow remains a valid lower bound if its two
                # variable edge flows fit. All other edges are frozen by context.
                if entry['value']>=r['amount'] and entry['used'][0]<=caps[0] and entry['used'][1]<=caps[1]:
                    return dict(primary='ALLOW',delivered='ALLOW',reused=True,audited=False,
                                basis='FEASIBLE_FLOW_BOUND',source_request=entry['source'],bound=entry['value'])
                upper=entry['cut_static']+sum(flag*cap for flag,cap in zip(entry['cut_flags'],caps))
                if upper<r['amount']:
                    return dict(primary='DENY',delivered='DENY',reused=True,audited=False,
                                basis='CUT_UPPER_BOUND',source_request=entry['source'],bound=upper)
        if self.template['request']['request_id']!=r['request_id']:
            p=self.adapter.prepared_cached(r,self.template)
        res=self.adapter.origin_certificate(p,mode=r['request_id']+'/CERT_CACHE_ORIGIN')
        cert=res['certificate'];value=verify(p['flow_graph'],cert) # charged operational verification
        positive={(u,v):f for u,v,f in cert['edge_flows']};side=set(cert['cut_source_side'])
        static=0;flags=[]
        for j,(u,v,capacity) in enumerate(p['flow_graph']['edges']):
            cross=int(u in side and v not in side)
            if j<2:flags.append(cross)
            else:static+=cross*capacity
        entry=dict(source=r['request_id'],value=value,used=[positive.get((0,1),0),positive.get((0,2),0)],
                   cut_static=static,cut_flags=flags,caps=list(caps),certificate=cert)
        self.certificates.append(entry)
        if len(self.certificates)>self.LIMIT:self.certificates.pop(0)
        self.by_caps[caps]=entry
        if len(self.by_caps)>256:self.by_caps.pop(next(iter(self.by_caps)))
        self.db.put('state',{'certificates':self.certificates,'capacities':list(self.by_caps.values())})
        return dict(primary=res['result'],delivered=res['result'],reused=False,audited=False,
                    basis='CERTIFIED_SOLVER',evidence_http=len(self.adapter.client.wire),certificate=cert)

class VersionSpace(Origin):
    def __init__(self,*args):
        super().__init__(*args)
        self.bases=[(g,a,b,d) for g in (0,1,2) for a in range(3) for b in range(3) if a or b for d in range(-3,4)]
        self.h={0:list(range(168*201)),1:list(range(168*201))}
        self.db.put('family_initial',{'schema':'168 bases x 201 ceilings; passive direct evaluation'})
    def pred(self,i,r):
        base,k=divmod(i,201);g,a,b,d=self.bases[base]
        return (g==0 or (r['vip'] if g==1 else not r['vip'])) and a*r['balance']+b*r['credit']+d>=r['amount'] and k>=r['amount']
    def query(self,r,index,audit=False,source=False):
        region=int(r['balance']>=r['amount']);hs=self.h[region];answers=set()
        if not source:
            for i in hs:
                answers.add(self.pred(i,r))
                if len(answers)>1:break
        primary=('ALLOW' if next(iter(answers)) else 'DENY') if len(answers)==1 else None
        reference=None;seq=None;before=len(hs)
        if source or primary is None or audit:
            res=super().query(r,index,audit,source);reference=res['delivered'];seq=res['evidence_http']
            self.h[region]=[i for i in hs if self.pred(i,r)==(reference=='ALLOW')]
            if self.h[region]!=hs:self.db.put('H'+str(region),self.h[region])
        delivered=reference if reference is not None else primary
        return dict(primary=primary if primary is not None else reference,delivered=delivered,
                    reused=primary is not None,audited=primary is not None and reference is not None,
                    reference=reference,basis='DIRECT_VERSION_SPACE' if primary is not None else 'REAL_ORIGIN',
                    region=region,H_before=before,H_after=len(self.h[region]),evidence_http=seq)
