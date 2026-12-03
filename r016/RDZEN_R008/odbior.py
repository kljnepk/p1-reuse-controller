"""Recheck R008 portable evidence and validate the original R007B host report."""
import argparse,base64,io,json
from pathlib import Path
import subprocess,sys
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(HERE))
from odtworz import canonical,require,sha,verify_release

PARENT_PACKAGE='a9bdb925f4db0bfe8f166c611a94d7010536f0b2c458c86dc9a5e0024acdc4c4'
PHASES=('diagnosis','binary_source','migration','checks','regression')


def parent_report(raw,parent):
    verify_release(parent)
    with ZipFile(io.BytesIO(raw)) as z:
        require(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'parent result archive')
        receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
        b=z.read('WYNIK_NATYWNY.json')
        native=json.loads(b)
    require(receipt['release']=='P1_RDZEN_R007B' and receipt['rank']==2026112008 and receipt['package_sha256']==PARENT_PACKAGE and
            receipt['native_sha256']==sha(b) and receipt['manager']=='P1_VERSIONED_HANDOFF_V1','checksum and identity of R007B acceptance')
    import tempfile
    with tempfile.TemporaryDirectory(prefix='p1-r008-parent-') as td:
        p=Path(td)/'wynik.json';p.write_bytes(b)
        subprocess.run([sys.executable,'-I','-B','-S',str(parent/'RDZEN_R007/qualified_r007b.py'),str(p),str(parent/'POMIARY/RDZEN_R007/ODBIOR.json')],check=True)
    require(receipt['environment']=={k:native[k] for k in ('host','arch','python','sqlite')} and
            len(native['collection']['blocks'])==12 and all(len(v['runs'])==18 for v in native['questions'].values()),'parent native series')
    return receipt,native


def portable(name,value):
    if name in ('diagnosis','binary_source'):
        return {k:v for k,v in value.items() if k not in ('host','python')}
    if name=='regression':
        sys.path.insert(0,str(ROOT/'RDZEN_R005'))
        # This file also bears the name odbior, so load the historic validator by its file identity.
        import importlib.util
        spec=importlib.util.spec_from_file_location('r005_semantics',ROOT/'RDZEN_R005/odbior.py')
        old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
        current=old.semantics(value)
        baseline=json.loads((ROOT/'POMIARY/RDZEN_R005/ODBIOR.json').read_text())
        require(value['summary']==current and {k:v for k,v in current.items() if k!='source'}==
                {k:v for k,v in baseline.items() if k!='source'},'R005/R004 functional regression')
        require(set(current['source'])==set(baseline['source']) and
                all(sha((ROOT/'KOD'/n).read_bytes())==h for n,h in current['source'].items()),'actual R008 regression sources')
        return current
    if name=='checks':
        r=json.loads((ROOT/'POMIARY/RDZEN_R007/ODBIOR.json').read_text())
        require(sha(canonical(value).encode())==r['checks_sha256'],'retained R007 counters and recovery')
    return value


def phase_sha(name,value):
    return sha(canonical(portable(name,value)).encode())


def validate(obj,ref,parent):
    require(obj['release']=='P1_RDZEN_R008' and set(obj['phases'])==set(PHASES) and
            ref=={n:phase_sha(n,obj['phases'][n]) for n in PHASES},'five original-gate signatures')
    raw=base64.b64decode(obj['parent_zip_b64'],validate=True)
    require(sha(raw)==obj['parent_zip_sha256'],'exact R007B result bytes')
    receipt,native=parent_report(raw,parent)
    require(receipt['environment']==obj['environment'] and obj['parent_native_sha256']==receipt['native_sha256'] and
            all(obj['phases'][name]['host']==obj['environment']['host'] for name in ('diagnosis','binary_source')) and
            native['collection']['identity']['machine']==obj['host_identity'],'same native measurement host')
    return obj


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('result',type=Path)
    p.add_argument('reference',type=Path)
    p.add_argument('parent',type=Path)
    a=p.parse_args()
    validate(json.loads(a.result.read_text()),json.loads(a.reference.read_text()),a.parent.resolve())
