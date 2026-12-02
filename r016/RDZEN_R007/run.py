"""Qualify R007 with durable balanced blocks and local worker-start diagnostics."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import ROOT,check
from times_r007 import measure
from checks_r007 import qualify_safety
from progress_r007b import Progress,atomic,checksum
from qualify import regression_evidence
from qualified_r007b import verify


def regression():
    with tempfile.TemporaryDirectory(prefix='p1-r007b-regresja-') as td:
        output=Path(td)/'previous.json'
        subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'RDZEN_R005/uruchom.py'),'--wynik',str(output)],check=True)
        return json.loads(output.read_text())


def phase(progress,name,run,signature,expected):
    def validate(value):
        check(signature(value)==expected,'independent acceptance '+name)
    progress.phase=name
    value=progress.load('phases',name,validate)
    if value is None:
        print('R007B_KONTROLA='+name,flush=True)
        value=run()
        validate(value)
        progress.save('phases',name,value)
    else:
        print('R007B_WZNOWIONO_KONTROLE='+name,flush=True)
    return value


def run(output,folder,diagnostics,reveal=False):
    reference=json.loads((ROOT/'POMIARY/RDZEN_R007/ODBIOR.json').read_text())
    output.parent.mkdir(parents=True,exist_ok=True)
    state=Progress(folder)
    with state.locked():
        try:
            result=measure(state)
            result['checks']=phase(state,'checks',qualify_safety,checksum,reference['checks_sha256'])
            result['regression']=phase(state,'regression',regression,lambda r:checksum(regression_evidence(r)),reference['regression_sha256'])
            result['collection']['completed_phases']=['checks','regression']
            state.phase='odbior'
            verify(result,reference)
            atomic(output,result)
            print('R007B_ODBIOR=ZAKONCZONY',flush=True)
        except (Exception,KeyboardInterrupt) as err:
            path=state.diagnostic(diagnostics,err)
            print('R007B_DIAGNOSTYKA='+str(path),flush=True)
            if reveal and platform.system()=='Darwin':
                subprocess.run(['/usr/bin/open','-R',str(path)],check=False)
            raise


if __name__=='__main__':
    sys.path.insert(0,str(HERE.parent/'RDZEN_R008'))
    from historia import run as run_archive
    run_archive(Path(__file__).name,sys.argv[1:])
