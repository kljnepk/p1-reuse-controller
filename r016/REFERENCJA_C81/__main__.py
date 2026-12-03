"""Weryfikacja i lokalny zapis wersjonowanego pakietu P1. Python 3.10+."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

RELEASE='P1_C81_C83T_R001'
ARCHIVE='P1_DLA_PROGRAMISTY_C81_C83T_R001.zip'
NATIVE='P1_C81_RECOVERY_R001_20261117'
COLLECTOR='NARZEDZIA/P1_C83T_POBIERZ_ZTM_R002.py'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block)
    return h.hexdigest()

def manifest(z):
    names=z.namelist()
    if len(names)!=len(set(names)) or 'MANIFEST.json' not in names:
        raise ValueError('Nieprawidłowy spis plików')
    for item in z.infolist():
        path=PurePosixPath(item.filename)
        if (not path.parts or path.is_absolute() or '..' in path.parts or '\\' in item.filename or
            path.as_posix()!=item.filename or item.is_dir() or stat.S_IFMT(item.external_attr>>16) not in (0,stat.S_IFREG)):
            raise ValueError('Nieprawidłowa ścieżka '+item.filename)
    data=json.loads(z.read('MANIFEST.json'))
    entries=data['files']
    if set(entries)!=(set(names)-{'MANIFEST.json'}):
        raise ValueError('Niezgodna lista plików')
    if data['release']!=RELEASE or sum(n.startswith('KOD/') for n in entries)!=649:
        raise ValueError('Niezgodna wersja lub liczba plików C81')
    for name,h in entries.items():
        if digest(z.read(name))!=h:raise ValueError('Niezgodna suma '+name)
    return entries

def check_tree(root,entries):
    good=0
    for name,h in entries.items():
        p=root/name
        if p.is_file() and not p.is_symlink() and file_digest(p)==h:
            good+=1
    return good

def install(z,source,project,entries):
    root=project/'dla_programisty'
    root.mkdir(parents=True,exist_ok=True)
    dest=root/RELEASE
    lockpath=root/('.'+RELEASE+'.lock')
    fd=os.open(lockpath,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if dest.is_symlink():raise ValueError('Docelowa ścieżka jest dowiązaniem '+str(dest))
        if dest.exists():
            saved=dest/ARCHIVE
            if not dest.is_dir() or not saved.is_file() or saved.is_symlink() or file_digest(source)!=file_digest(saved):
                raise ValueError('W katalogu docelowym są inne pliki. Wybierz osobny katalog opcją --projekt. '+str(dest))
        else:
            with tempfile.TemporaryDirectory(prefix='.P1-instalacja-',dir=root) as stage:
                tree=Path(stage)/RELEASE
                tree.mkdir()
                for n in z.namelist():
                    p=tree/n
                    p.parent.mkdir(parents=True,exist_ok=True)
                    p.write_bytes(z.read(n))
                copy=tree/ARCHIVE
                shutil.copyfile(source,copy)
                if file_digest(source)!=file_digest(copy):raise IOError('Niezgodna kopia ZIP')
                if check_tree(tree,entries)!=len(entries):raise IOError('Niepełny zapis katalogu')
                tree.rename(dest)
    code={n[4:]:h for n,h in entries.items() if n.startswith('KOD/')}
    old=project/'narzedzia'/NATIVE/'KOD'
    print('C81_W_POPRZEDNIEJ_INSTALACJI='+str(check_tree(old,code))+'/649 '+str(old),flush=True)
    print('C81_W_KATALOGU_PROGRAMISTY='+str(check_tree(dest/'KOD',code))+'/649 '+str(dest/'KOD'),flush=True)
    print('PACZKA_DLA_PROGRAMISTY='+str(dest/ARCHIVE),flush=True)
    return dest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zapisz',action='store_true',help='utwórz wyraźny katalog z kodem i gotowym ZIP-em')
    p.add_argument('--pobierz-ztm',action='store_true',help='pobierz rozkład i cztery migawki do do_odeslania')
    p.add_argument('--projekt',type=Path,default=Path.home()/'implementacja_p1',help='katalog projektu')
    p.add_argument('--bez-findera',action='store_true',help='pomiń pokazanie pakietu po instalacji')
    a=p.parse_args()
    project=a.projekt.expanduser().resolve()
    source=Path(sys.argv[0]).resolve()
    if not zipfile.is_zipfile(source):
        p.exit(2,'Opcje zapisu dotyczą pobranego pliku ZIP. Po rozpakowaniu zacznij od CZYTAJ_MNIE.md.\n')
    with zipfile.ZipFile(source) as z:
        entries=manifest(z)
        print('PAKIET_ZWERYFIKOWANY=649_PLIKOW_C81, '+str(len(entries))+' plików w manifeście',flush=True)
        dest=install(z,source,project,entries) if a.zapisz else None
        if dest and platform.system()=='Darwin' and not a.bez_findera and not a.pobierz_ztm:
            subprocess.run(['/usr/bin/open','-R',str(dest/ARCHIVE)],check=False)
        if a.pobierz_ztm:
            with tempfile.TemporaryDirectory(prefix='p1-ztm-') as work:
                script=Path(work)/Path(COLLECTOR).name
                script.write_bytes(z.read(COLLECTOR))
                return subprocess.call([sys.executable,'-I','-B','-S',str(script),'--output',str(project/'do_odeslania')])
    return 0

if __name__=='__main__':
    try:raise SystemExit(main())
    except (OSError,ValueError,KeyError,zipfile.BadZipFile) as exc:
        print('STOP_PAKIETU_P1='+str(exc),file=sys.stderr);raise SystemExit(2)
