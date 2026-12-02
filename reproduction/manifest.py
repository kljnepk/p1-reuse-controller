"""Generate the public content manifest from the Git index and checked-out bytes."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify import MANIFEST, ROOT, member, sha


def build():
    raw=subprocess.check_output(['git','-C',str(ROOT),'ls-files','-z'])
    names=sorted(n.decode('utf-8') for n in raw.split(b'\0') if n)
    files={name:sha(member(ROOT,name)) for name in names if name!=MANIFEST}
    if not files:
        raise ValueError('The Git index is empty')
    return json.dumps({'format':1,'algorithm':'SHA-256','files':files},sort_keys=True,indent=2,ensure_ascii=False)+'\n'


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--write',action='store_true',help='Replace the candidate manifest after staging changes')
    args=p.parse_args()
    data=build()
    if args.write:
        path=ROOT/MANIFEST
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,delete=False) as t:
            t.write(data)
        Path(t.name).replace(path)
    else:
        sys.stdout.write(data)

