"""Reproducible add-only release from the exact C78 native source archive."""
import argparse
import ast
import hashlib
import json
import sys
import zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from INSTALL_C81 import ID,PARENT_PIN,source_read
from BUILD_START_C81 import build


def release(code,parent,output):
    code,parent,output=Path(code).resolve(),Path(parent).resolve(),Path(output).resolve()
    old=source_read(parent)
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert all((code/n).read_bytes()==data for n,data in old.items()),'C81_PARENT_SOURCE_MODIFIED'
    current={p.relative_to(code).as_posix():p.read_bytes() for p in code.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
    new={n:b for n,b in current.items() if n not in old and n!='SOURCE_FREEZE_C81.json'}
    assert new and all('/' not in n for n in new),'C81_RELEASE_FLAT_SCOPE'
    for n,b in new.items():
        if n.endswith('.py'):ast.parse(b,filename=n)
    freeze={'parent_zip_sha256':PARENT_PIN,'parent_files_sha256':{n:sha(b) for n,b in sorted(old.items())},
            'new_files_sha256':{n:sha(b) for n,b in sorted(new.items())},
            'current_production_sha256':{n:sha(new[n]) for n in ('CONTROLLER_C81.py','RUNTIME_C81.py','OUTCOMES_C81.py')},
            'status':'FROZEN_RELEASE_REQUIRES_EXECUTED_QUALIFICATION',
            'learning_policy_changes':0,'monitoring_frequency_changes':0}
    raw=(json.dumps(freeze,sort_keys=True,indent=2)+'\n').encode()
    (code/'SOURCE_FREEZE_C81.json').write_bytes(raw);new['SOURCE_FREEZE_C81.json']=raw
    output.mkdir(parents=True,exist_ok=True)
    package=output/(ID+'_WYDANIE.zip')
    manifest=''.join(sha(b)+'  '+n+'\n' for n,b in sorted(new.items())).encode('ascii')
    with zipfile.ZipFile(package,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted({**new,'MANIFEST_SHA256.txt':manifest}.items()):
            info=zipfile.ZipInfo(ID+'/'+n,date_time=(2026,11,17,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100600<<16;z.writestr(info,b)
    starter=output/'P1_C81_JEDEN_PLIK_R001_20261117.sh'
    build(package,starter)
    print(json.dumps({'release_entries':len(new),'parent_sources':len(old),'release_sha256':sha(package.read_bytes()),
                      'starter_sha256':sha(starter.read_bytes()),'starter_bytes':starter.stat().st_size},sort_keys=True))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('code','parent','output'):p.add_argument('--'+name,required=True)
    a=p.parse_args();release(a.code,a.parent,a.output)
