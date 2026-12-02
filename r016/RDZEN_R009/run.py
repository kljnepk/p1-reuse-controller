"""Run the release's local, resumable acceptance and independently verify every phase."""
import argparse,json,platform,sqlite3,subprocess,sys,tempfile
from hashlib import sha256
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(HERE),str(ROOT/'RDZEN_R007')]
from host_r007b import host_identity
from progress_r007b import Progress,atomic
from poprzednie import restore,EVIDENCE
from proby import PROFILES,ARMS,check,protocol
from geometria import run as geometry

RELEASE='P1_RDZEN_R009'
PHASES=PROFILES+('wznowienie','geometria','regresja')


def hashed(x):
    return sha256(json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()


def environment():
    return dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version)


def qualify_part(name,item,reference):
    check(hashed(item)==reference[name],'zmieniony wynik etapu '+name)
    if name not in PROFILES:
        return
    arms=item['arms']
    check(set(arms)==set(ARMS),'methods')
    n=len(protocol(name)[1])
    check(all(v['verified']==n for k,v in arms.items() if not (name=='limit7' and k=='R008')),'complete client outputs')
    check(not arms['INDEX']['wrong_effects'],'reference index')
    if name in ('relacja','odwrotna','kontrast','kontrast_nowy'):
        new=arms['R009']
        repaired=new['repairs'][0]
        check(repaired['stage']=='DONE' and {v['label'] for v in repaired['sides']}=={'ALLOW','DENY'} and
              repaired['grid_members']==[1,2],'one repair on both sides')
        check(all(set(c['members'])<={1,2} and c['bound_sides']==['E1','E2'] for c in new['certificates'])
              and len(new['certificates'])==2,'issued scope')
        check(len(new['third_member'])==3 and all(v[0]=='PHYSICAL_RESULT' and not v[1] and v[3]=='PAID_FALLBACK'
              for v in new['third_member'].values()),'out-of-slice actual physical reads')
    if name=='kontrast':
        check(arms['R008']['wrong_effects'][-1]==['q7','YCHILD','DENY','ALLOW'] and
              new['wrong_effects']==[['training','INITIAL_Y1','ALLOW','DENY']],'later effect compared')
    if name=='limit7':
        check(arms['R008']['verified']==0 and arms['R009']['repairs'][0]['reason']=='SUBSET_BUDGET_EXCEEDED','bounded fallback')


def qualify(data):
    ref=json.loads((EVIDENCE/'ODBIOR.json').read_text())
    check(data['release']==RELEASE and len(data['phases'])==len(PHASES) and set(ref)==set(PHASES),'complete native release')
    check(data['parent_evidence_sha256']==sha256((EVIDENCE/'ODBIOR_R008_IMAC.json').read_bytes()).hexdigest() and
          data['protocol_sha256']==sha256((EVIDENCE/'protokol.json').read_bytes()).hexdigest(),'lineage and protocol')
    for name in PHASES:
        qualify_part(name,data['phases'][name],ref)
    return data


def run(output,storage):
    ref=json.loads((EVIDENCE/'ODBIOR.json').read_text())
    progress=Progress(storage)
    with progress.locked(), tempfile.TemporaryDirectory(prefix='p1-r009-odbior-') as td:
        folder=Path(td)
        parent=restore(folder/'R008')
        completed={}
        for name in PHASES:
            progress.phase=name
            def gate(value):
                qualify_part(name,value,ref)
            value=progress.load('phases',name,gate)
            if value is None:
                print('R009_TEST='+name,flush=True)
                path=folder/(name+'.json')
                if name=='geometria':
                    value=geometry()
                else:
                    file='proby.py' if name in PROFILES else name+'.py'
                    args=[sys.executable,'-I','-B','-S',str(HERE/file),'--wynik',str(path)]
                    if name in PROFILES:
                        args+=['--profil',name]
                    if name!='regresja':
                        args+=['--rodzic',str(parent)]
                    subprocess.run(args,check=True)
                    value=json.loads(path.read_text())
                gate(value)
                progress.save('phases',name,value)
            else:
                print('R009_WZNOWIONO='+name,flush=True)
            completed[name]=value
        result=dict(release=RELEASE,environment=environment(),host_identity=host_identity(),
                    kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),phases=completed,
                    parent_evidence_sha256=sha256((EVIDENCE/'ODBIOR_R008_IMAC.json').read_bytes()).hexdigest(),
                    protocol_sha256=sha256((EVIDENCE/'protokol.json').read_bytes()).hexdigest())
        qualify(result);atomic(output,result)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--wynik',type=Path);g.add_argument('--sprawdz',type=Path)
    p.add_argument('--stan',type=Path)
    a=p.parse_args()
    if a.sprawdz:
        qualify(json.loads(a.sprawdz.read_text()))
    else:
        check(a.stan is not None,'katalog punktów wznowienia')
        run(a.wynik,a.stan)
