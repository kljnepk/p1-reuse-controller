"""Use the complete P1 lifecycle in the local class selected by the public controller."""
import json
import os
from pathlib import Path
import sys
from KERNEL_C6D import dg,js,require
from LOCAL_CLASSES_R014 import Catalog,endpoint_code
from SCHEMA_C70 import Schema
from VALUE_ADAPTER_R013 import Adapter as ParentAdapter
from VALUE_CONTROLLER_R013 import Controller as ParentController
from VALUE_OUTCOME_R013 import build,stored
from VALUE_R013 import observation

SERVICE_PIN='74ed8dcbd34675fce9c039201236b91468203059061f593669811f9918536d9d'

class Adapter(ParentAdapter):
    service_file='SERVICE_R014.py'
    service_pin=SERVICE_PIN
    endpoint_digest=staticmethod(endpoint_code)

    def __init__(self,code,work,k,contract):
        super().__init__(code,work,k,contract)
        self.catalog=Catalog(self.schema);self.scope=contract['r014_class']
        require(all(self.catalog.owner(contract[key])==self.scope for key in ('e1','seed_negative')) and
                all(r.get('catalog_sha')==self.catalog.digest for r in self.ready.values()),'R014_BRANCH_BIND')

    def prepare(self,ident,q,mode):
        require(self.catalog.owner(q)==self.scope,'R014_CROSS_CLASS_REQUEST')
        return super().prepare(ident,q,mode)

    def physical(self,ident,q,mode,source):
        lab,raw=super().physical(ident,q,mode,source);r=raw['join_receipt']
        require(r['class_id']==r['lease']['class_id']==self.scope,'R014_SCOPE_ORIGIN')
        return lab,raw

    def make_proof(self,box,label,epoch,revision,hsha,anchor):
        proof=super().make_proof(box,label,epoch,revision,hsha,anchor)
        require(all(self.catalog.owner(q)==self.scope for q in self.box_points(box)),'R014_CERTIFICATE_CROSSES_CLASS')
        proof['local_class']=self.catalog.guard(self.scope)
        return proof

    def remote_commit(self,ident,q,label,cert_sha,source_sha,lease):
        require(self.catalog.owner(q)==lease['class_id']==self.scope,'R014_SCOPE_DISPATCH')
        status,data,extra=super().remote_commit(ident,q,label,cert_sha,source_sha,lease)
        require(data['class_id']==self.scope,'R014_SCOPE_ACK')
        return status,data,extra

def publication(db,row):
    result=build(db,row,SERVICE_PIN)
    config=json.loads(db.execute('SELECT body FROM c70_binding WHERE id=1').fetchone()[0])['contract']
    scope=config['r014_class'];catalog=Catalog(Schema(config['schema']))
    require(catalog.owner(result['coord'])==scope,'R014_PUBLIC_SCOPE')
    for effect in result['effects']:
        _,anchor,_=observation(db,effect['source'])
        require(anchor['class_id']==scope,'R014_HISTORICAL_VALUE_OWNER')
        if effect['kind']=='YCHILD':
            link=db.execute('SELECT c.proof,o.response FROM issues i JOIN certificates c ON c.id=i.certificate '
                            'JOIN l_outbox o ON o.id=i.id WHERE i.id=?',(effect['id'],)).fetchone()
            require(link and json.loads(link[0])['local_class']==catalog.guard(scope) and
                    json.loads(link[1])['class_id']==scope,'R014_HISTORICAL_CLASS_PROOF')
    return dict(result,class_id=scope)

def read_publication(db,row):
    return stored(db,row,publication)

class Controller(ParentController):
    adapter_type=Adapter
    build_outcome=staticmethod(publication)
    stored_outcome=staticmethod(read_publication)
    more_binding_files=('LOCAL_ENGINE_R014.py','LOCAL_CLASSES_R014.py','LOCAL_ROUTER_R014.py','SERVICE_R014.py')

    def __init__(self,code,work,fault=None):
        super().__init__(code,work,fault)
        parent=next((p for p in self.work.parents if (p/'LOCAL_ROUTER.sqlite').is_file()),None)
        require(parent is not None,'R014_MISSING_PUBLIC_CONTROLLER')
        private=parent/'PRIVATE'
        def guard(name,args):
            if not self.guard_active:
                return
            if name=='import' and args[0] in ('SERVICE_R014','PARSER_VALUE_R013','argparse_cpython'):
                raise RuntimeError('R014_PRIVATE_APPLICATION')
            if name in ('open','sqlite3.connect') and isinstance(args[0],(str,bytes,os.PathLike)):
                path=Path(os.fsdecode(args[0])).resolve()
                if private in path.parents or path.name=='argparse_cpython.py':
                    raise RuntimeError('R014_PRIVATE_APPLICATION')
        sys.addaudithook(guard)

    def submit(self,ident,q):
        require(self.j.catalog.owner(q)==self.j.scope,'R014_SUBMIT_SCOPE')
        self.c.execute("INSERT OR IGNORE INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(ident,js(q)))
        row=self.c.execute('SELECT coord FROM l_inbox WHERE id=?',(ident,)).fetchone()
        require(row and row[0]==js(q),'R014_BRANCH_ID_CONFLICT')
        self.drain()
        return self.result(ident)

    def repair_step(self):
        if self.fault=='R014_BRANCH_QUARANTINED':
            from RUNTIME_C6L import get
            job=get(self.c,'job')
            row=self.c.execute('SELECT stage,data FROM l_repairs WHERE id=?',(job,)).fetchone()
            if row and row['stage']=='SOURCE' and json.loads(row['data'])['old_revision']>1:
                self.pause(self.fault,dict(scope=self.j.scope,job=job))
        return super().repair_step()
