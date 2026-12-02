import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import OLD_HARNESS,parent_result,versions
from audit import read_source
from count_work import count_both
from recovery import gates

def qualify_safety():
    parent=parent_result()
    with tempfile.TemporaryDirectory(prefix='p1-r007-check-') as td:
        base=Path(td);codes,_=versions(base)
        checks=gates(base,codes)
        oracle,inventory=read_source(OLD_HARNESS/'GTFS.zip')
        counts=count_both(base,codes,oracle,inventory,parent['questions']['all_stops'])
    return dict(recovery=checks,reconstructions=counts)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--wynik',type=Path,required=True)
    p.parse_args().wynik.write_text(json.dumps(qualify_safety(),sort_keys=True,indent=2)+'\n')
