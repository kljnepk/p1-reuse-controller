"""Native R016 acceptance, with checkpointed phases and independent receipt validation."""
import argparse
import json
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recovery
import study
import next_request
from study import ROOT, CASES, FIXTURE_SHA
from plan_r015 import laboratory, sha, stamp, check
from evidence_r014 import verify as verify_classes
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from progress_r007b import Progress,atomic
from host_r007b import host_identity

E=ROOT/'POMIARY/R016'
BACK=E/'R015'
RELEASE='P1_ODCZYT_R016'
PARENT_PACKAGE='d39e9e01e75c96c2c14268d552dacacf12834314fbe555c84e4797d271092054'
PARENT_MANIFEST='fd58897bad68d535d6ceeb7d8edc234b4163a60356be794eca17f689c952553d'
NATIVE='P1_POROWNANIE_R015_WYNIK_20261126T175042Z_60954f1b58.zip'
NATIVE_JSON='fe26fca7044ae9478f6b1bcb5b76c6e2ab659567e2235fd3c95ea097476b22b2'
PHASES=(*CASES,'wznowienie','inna_wersja','kolejny_klient','typ_bledu','dwie_klasy')

def parent_view(dest):
    raw=(BACK/'MANIFEST.json').read_bytes()
    check(sha(raw)==PARENT_MANIFEST,'manifest R015')
    dest.mkdir()
    for name,h in json.loads(raw)['files'].items():
        src=BACK/name if (BACK/name).is_file() else ROOT/name
        check(sha(src.read_bytes())==h,'źródło R015 '+name)
        target=dest/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src,target)
    (dest/'MANIFEST.json').write_bytes(raw)

def parent_bytes():
    p=E/NATIVE
    check(sha(p.read_bytes())==recovery.PARENT_NATIVE,'wynik iMaca R015')
    with ZipFile(p) as z:
        check(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'archiwum z iMaca')
        raw=z.read('WYNIK_NATYWNY.json')
        rec=json.loads(z.read('ODBIOR_NATYWNY.json'))
    check(sha(raw)==rec['native_sha256']==NATIVE_JSON and rec['package_sha256']==PARENT_PACKAGE and
          rec['release']=='P1_POROWNANIE_R015' and rec['environment']['host']=='Darwin','pochodzenie')
    return raw

def identity():
    m=json.loads((ROOT/'MANIFEST.json').read_text())
    check(m['release']==RELEASE and m['parent_developer_sha256']==PARENT_PACKAGE,'manifest R016')
    actual={p.relative_to(ROOT).as_posix():sha(p.read_bytes()) for p in (ROOT/'KOD').rglob('*')
            if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc'}
    check(actual=={n:h for n,h in m['files'].items() if n.startswith('KOD/')} and len(actual)==671,'rdzeń R016')
    prior=json.loads((BACK/'MANIFEST.json').read_text())['files']
    check({n for n,h in actual.items() if prior.get(n)!=h}=={'KOD/VALUE_CONTROLLER_R013.py','KOD/LOCAL_UPGRADE_R014.py'},
          'dwie zmiany w działającym rdzeniu')
    return stamp(actual)

def verify(name,data):
    if name in CASES:
        return study.assess(name,data)
    if name in ('wznowienie','inna_wersja'):
        return recovery.assess(name,data)
    if name=='kolejny_klient':
        return next_request.assess(data)
    if name=='typ_bledu':
        old=json.loads((ROOT/'POMIARY/WARTOSC_R013/LINUX/blad.json').read_text())
        check(data==old,'odtworzenie kompletnego profilu wartości błędu')
        return dict(requests=len(data['rows']),target=data['total_reads'])
    check(name=='dwie_klasy' and data['evidence_sha256']==stamp(data['evidence']),'regresja dwóch klas')
    p=verify_classes('ordinary',data['evidence'])
    ref=json.loads((ROOT/'POMIARY/KLASY_R014/LINUX/ordinary.json').read_text())['portable']
    check(p==data['portable']==ref,'regresja bez adaptera R015')
    return {k:p[k] for k in ['requests','correct','target_calls','healthy_during','initial_wrong','after_wrong']}

def summarize(rows):
    before=json.loads(parent_bytes())['summary']
    out={name:verify(name,rows[name]) for name in PHASES}
    for name,(world,method,variant) in CASES.items():
        previous=(before['worlds'][world]['methods'][method] if variant=='fixed' else
                  before['supplement']['/'.join([world,method,variant])])
        out[name]['parent_target']=previous['target']
        out[name]['parent_correct']=previous['correct']
        out[name]['parent_early']=previous['correct_early']
    return out

def validate(r):
    check(r['release']==RELEASE and r['parent_package_sha256']==PARENT_PACKAGE and
          r['parent_native_sha256']==recovery.PARENT_NATIVE and r['core_digest']==identity() and
          r['fixture_sha256']==FIXTURE_SHA and set(r['phases'])==set(PHASES),'tożsamość odbioru')
    check(r['summary']==summarize(r['phases']),'podsumowanie R016')

def run(path,state):
    with tempfile.TemporaryDirectory(prefix='p1-r016-') as td:
        temp=Path(td);previous=temp/'R015'
        parent_view(previous)
        native=temp/'R015-mac.json';native.write_bytes(parent_bytes())
        subprocess.run([sys.executable,'-I','-B','-S',str(previous/'POROWNANIE_R015/run.py'),'--sprawdz',str(native)],check=True)
        print('R016_RODZIC=R015_DARWIN_12_BLOKOW_60_PRZEBIEGOW',flush=True)
        new=temp/'nowy';pin=laboratory(new)
        check(pin==FIXTURE_SHA,'identyczne stanowisko')
        old=temp/'stary';shutil.copytree(new,old)
        for src in (BACK/'KOD').glob('*.py'):
            shutil.copyfile(src,old/src.name)
        progress=Progress(state);phases={}
        with progress.locked():
            for name in PHASES:
                progress.phase=name
                data=progress.load('phases',name,lambda x:verify(name,x))
                if data is None:
                    print('R016_TEST='+name,flush=True)
                    work=temp/name;work.mkdir()
                    if name in CASES:
                        data=study.measure(name,new,work)
                    elif name in ('wznowienie','inna_wersja'):
                        data=recovery.run(old,new,work,context=name=='inna_wersja')
                    elif name=='kolejny_klient':
                        data=next_request.run(old,new,work)
                    else:
                        args=(['WARTOSC_R013/measure.py','--profil','blad'] if name=='typ_bledu' else
                              ['KLASY_R014/scope_trial.py','--profil','ordinary'])
                        output=work/'data.json'
                        subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/args[0]),*args[1:],'--wynik',str(output)],check=True)
                        data=json.loads(output.read_text())
                    print('R016_SPRAWDZONO='+name+' '+json.dumps(verify(name,data),ensure_ascii=False),flush=True)
                    progress.save('phases',name,data)
                else:
                    print('R016_WZNOWIONO='+name,flush=True)
                phases[name]=data
            record=dict(release=RELEASE,environment=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),
                        sqlite=sqlite3.sqlite_version),kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),host_identity=host_identity(),
                        parent_package_sha256=PARENT_PACKAGE,parent_native_sha256=recovery.PARENT_NATIVE,core_digest=identity(),
                        fixture_sha256=pin,phases=phases,summary=summarize(phases))
            validate(record);atomic(path,record)

def render(record):
    s=record['summary']
    names=['Dane stałe','Zmiana opcji długiej','Zmiana opcji krótkiej','Nowa pisownia po zmianie','Kontrola przed wysłaniem']
    out=['# P1 R016. Jak kontroler wykorzystuje świeży odczyt','',
         'Komputer wykonujący pomiar: '+str(record['environment']['host'])+' '+str(record['environment']['arch'])+'.',
         'Każdy wiersz obejmuje 24 żądania i cztery wspólne początkowe odczyty. Kolumna R015 pochodzi z przesłanego odbioru na iMacu. Kolumny R016 pochodzą ze świeżych wykonań na tym komputerze.',
         '','| Próba | Wykonania parsera R015 | Wykonania parsera R016 | Poprawne odpowiedzi R016 | Błędne wysyłki początkowe | Błędne wysyłki późniejsze | Poprawne wysyłki przed odczytem R015 → R016 |',
         '|---|---:|---:|---:|---:|---:|---:|']
    for case,title in zip(CASES,names):
        x=s[case]
        out.append(f"| {title} | {x['parent_target']} | {x['target']} | {x['correct']}/{x['requests']} | {x['initial']} | {x['late']} | {x['parent_early']} → {x['early']} |")
    x=s['wznowienie']
    out+=['',f"Na nowych liczbach zmiana {x['previous']} → {x['verified']} spowodowała wycofanie lokalnych zezwoleń przy pierwszym sprzecznym odczycie. Druga klasa odpowiedziała {x['healthy']} podczas zatrzymania pierwszej. Parser nigdy wcześniej nie wykonał tych dokładnych argumentów zdrowej klasy. Zachowano wszystkie sześć historycznych odpowiedzi przy przejściu z R015. Powtórzenie zakończonego żądania nie wywołało węzła.",
          '','W osobnej próbie zmiana jawnej wersji źródła podczas oczekiwania wycofała stare zezwolenia. Kontroler zachował fizyczną odpowiedź i rozpoznał oba konteksty jako nieporównywalne.',
          '', 'Wariant z pierwszym wystąpieniem zmienionej pisowni pokazuje granicę kontroli okresowej. Przed pierwszym odczytem źródła klient może otrzymać poprzednią wartość. Pierwotne błędy podczas nauki również pozostają w rozliczeniu. W tej serii mierzymy liczbę wykonań i błędy. Koszt czasowy zależy od hosta i nie stanowi kryterium odbioru.',
          '', 'Testy na zwykłym parserze obejmują także wartość będącą błędem oraz działanie dwóch klas bez adaptera zmieniającego dane źródła. Szczegóły przebiegów, zdarzeń i kontroli zawiera WYNIK_NATYWNY.json.']
    paired=s['kolejny_klient']
    out+=['','## Dwie zmienione pisownie w jednej klasie','',
          'Jedna zmiana danych objęła zapis z trzema i z czterema zerami. Najpierw wymuszono fizyczny odczyt już znanego zapisu. Kolejny klient podał zapis z czterema zerami, którego wcześniej nie wykonano. Każda metoda dostała te same 9 żądań. Odrębna seria bezpośrednich odczytów wyznacza wartość odniesienia dla każdego z nich. To dodatkowa kontrolowana próba skutku poprawki.',
          '','| Kontroler | Odpowiedź następnemu klientowi | Poprawne odpowiedzi / 9 | Błędy początkowe | Błędne późniejsze wysyłki | Wywołania parsera |',
          '|---|---:|---:|---:|---:|---:|']
    for label in ('R015','R016','ODCZYT'):
        row=paired[label]
        out.append(f"| {label} | {row['next_value']:g} | {row['correct']} | {row['initial']} | {row['late']} | {row['target']} |")
    return '\n'.join(out)+'\n' 

if __name__=='__main__':
    ap=argparse.ArgumentParser();mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--wynik',type=Path);mode.add_argument('--sprawdz',type=Path);mode.add_argument('--raport',type=Path)
    mode.add_argument('--odtworz-r015',type=Path)
    ap.add_argument('--stan',type=Path);ap.add_argument('--md',type=Path);a=ap.parse_args()
    if a.odtworz_r015:
        parent_view(a.odtworz_r015)
    elif a.wynik:
        check(a.stan is not None,'katalog wznowienia');run(a.wynik,a.stan)
    else:
        r=json.loads((a.sprawdz or a.raport).read_text());validate(r)
        if a.raport:
            check(a.md is not None,'miejsce zapisu raportu');a.md.write_text(render(r),encoding='utf-8')
