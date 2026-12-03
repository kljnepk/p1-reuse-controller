"""Full native acceptance of R008, with resumable independently qualified phases."""
import argparse,base64,json,os,platform,sqlite3,subprocess,sys,tempfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(HERE))
import odtworz,sprawdz_poprawke,migracja
from odbior import PHASES,parent_report,phase_sha,validate
from odtworz import require,sha

def script_result(script):
    with tempfile.TemporaryDirectory(prefix='p1-r008-retest-') as folder:
        out=Path(folder)/'wynik.json'
        subprocess.run([sys.executable,'-I','-B','-S',str(script),'--wynik',str(out)],check=True)
        return json.loads(out.read_text())


def child_phase(name,parent):
    if name=='diagnosis':return odtworz.run(parent)
    if name=='binary_source':return sprawdz_poprawke.run(parent,ROOT/'KOD')
    if name=='migration':return migracja.run(parent,ROOT/'KOD')
    if name=='checks':return script_result(ROOT/'RDZEN_R007/checks_r007.py')
    if name=='regression':return script_result(ROOT/'RDZEN_R005/uruchom.py')
    raise ValueError(name)


def run(out,parent,previous,state,diagnostics):
    raw=previous.read_bytes()
    receipt,native=parent_report(raw,parent)
    sys.path.insert(0,str(ROOT/'RDZEN_R007'))
    from progress_r007b import Progress,atomic
    from host_r007b import host_identity
    machine=host_identity()
    env=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version)
    require(env==receipt['environment'] and native['collection']['identity']['machine']==machine and
            native['collection']['identity']['kernel']==platform.release(),'native parent must be measured on this host')
    reference=json.loads((ROOT/'POMIARY/RDZEN_R008/ODBIOR.json').read_text())
    progress=Progress(state/receipt['native_sha256'])
    with progress.locked():
        outcomes={}
        try:
            for name in PHASES:
                progress.phase=name
                def assert_phase(value):
                    require(phase_sha(name,value)==reference[name],'R008 phase '+name)
                data=progress.load('phases',name,assert_phase)
                if data is None:
                    print('R008_TEST='+name,flush=True)
                    with tempfile.TemporaryDirectory(prefix='p1-r008-phase-') as td:
                        f=Path(td)/'phase.json'
                        subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_phase',name,str(parent),str(f)],check=True)
                        data=json.loads(f.read_text())
                    assert_phase(data)
                    progress.save('phases',name,data)
                else:
                    print('R008_WZNOWIONO='+name,flush=True)
                outcomes[name]=data
            result=dict(release='P1_RDZEN_R008',parent_zip_sha256=sha(raw),parent_zip_b64=base64.b64encode(raw).decode('ascii'),
                        parent_native_sha256=receipt['native_sha256'],environment=env,host_identity=machine,
                        kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),phases=outcomes)
            validate(result,reference,parent)
            atomic(out,result)
            print('R008_ODBIOR=ZAKONCZONY',flush=True)
        except (Exception,KeyboardInterrupt) as error:
            diag=progress.diagnostic(diagnostics,error)
            dest=diag.with_name(diag.name.replace('R007B','R008'))
            # The shared supervisor writes R007B in DIAGNOZA.json. Reissue it with this release's name.
            from zipfile import ZipFile,ZIP_DEFLATED
            with ZipFile(diag) as a,ZipFile(dest,'x',compression=ZIP_DEFLATED) as z:
                for n in a.namelist():
                    d=a.read(n)
                    if n=='DIAGNOZA.json':
                        record=json.loads(d);record['release']='P1_RDZEN_R008';d=json.dumps(record,ensure_ascii=False,indent=2).encode()
                    z.writestr(n,d)
            diag.unlink()
            print('R008_DIAGNOSTYKA='+str(dest),flush=True)
            if platform.system()=='Darwin':subprocess.run(['/usr/bin/open','-R',str(dest)],check=False)
            raise

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_phase':
        data=child_phase(sys.argv[2],Path(sys.argv[3]))
        odtworz.saved(Path(sys.argv[4]),data)
    else:
        p=argparse.ArgumentParser()
        for k in ('wynik','rodzic','wynik-rodzica','stan','diagnostyka'):p.add_argument('--'+k,type=Path,required=True)
        a=p.parse_args()
        run(a.wynik,a.rodzic.resolve(),a.wynik_rodzica,a.stan,a.diagnostyka)
