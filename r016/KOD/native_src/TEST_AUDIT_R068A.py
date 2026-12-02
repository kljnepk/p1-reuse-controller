"""Negative tamper tests for independent R068A offline auditor, using copies."""
from __future__ import annotations
import copy,json,shutil,tempfile,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from AUDIT_R068A import audit

def mutate(path:Path,name:str,kind:str):
    target=path/name
    if kind=='json':
        doc=json.loads(target.read_text())
        doc['status']='FAKE_SUCCESS'
        target.write_text(json.dumps(doc)+'\n')
    else:
        lines=target.read_text().splitlines()
        obj=json.loads(lines[-1])
        if kind=='cert':obj['max_flow']=obj['max_flow']+999
        if kind=='wire':
            # Guaranteed wrong first recorded local HTTP response;
            # should fail wire/reference or certificate equality.
            obj['response']['result']='INVALID_LABEL'
        if kind=='events':obj['event_type']='FAKE_EVENT'
        lines[-1]=json.dumps(obj)
        target.write_text('\n'.join(lines)+'\n')

def tests(root:Path):
    assert audit(root,'positive')['status']=='PASS'
    controls=[('R068A_REVIEW.json','json'),('ORIGIN_CERTIFICATES.jsonl','cert'),
              ('RAW_HTTP.jsonl','wire'),('EVENTS.jsonl','events')]
    with tempfile.TemporaryDirectory(prefix='p1_r068a_tamper_') as tmp:
        tmp=Path(tmp)
        for k,(name,kind) in enumerate(controls,1):
            d=tmp/('case'+str(k));d.mkdir()
            for fname in ('R068A_REVIEW.json','ORIGIN_CERTIFICATES.jsonl',
                          'RAW_HTTP.jsonl','EVENTS.jsonl','authority.sqlite'):
                shutil.copyfile(root/fname,d/fname)
            mutate(d,name,kind)
            try:audit(d,'positive')
            except (AssertionError,KeyError,ValueError):pass
            else:raise AssertionError('AUDITOR_ACCEPTED_TAMPERING:'+name)
    print('R068A_AUDIT_TAMPER_CONTROLS=PASS; CONTROLS=4',flush=True)

if __name__=='__main__':
    assert len(sys.argv)==2
    tests(Path(sys.argv[1]))
