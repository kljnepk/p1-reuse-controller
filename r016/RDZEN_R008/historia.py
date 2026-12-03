"""Run an archived R007B CLI against its exact code and manifest."""
import hashlib,io
from pathlib import Path
import subprocess,sys,tempfile
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
PIN='3f0a028c10647e71771dc737e29a9a7dd6ef77fc68ca92af5d6121c9fc3cd146'
BUNDLE='a9bdb925f4db0bfe8f166c611a94d7010536f0b2c458c86dc9a5e0024acdc4c4'

def run(name,args):
    if name not in ('run.py','qualified_r007b.py'):raise ValueError(name)
    p=ROOT/'POMIARY/RDZEN_R008/P1_RDZEN_R007B_AKTUALIZUJ.pyz'
    if hashlib.sha256(p.read_bytes()).hexdigest()!=PIN:raise ValueError('R007B installer')
    with ZipFile(p) as outer:data=outer.read('P1_DLA_PROGRAMISTY.zip')
    if hashlib.sha256(data).hexdigest()!=BUNDLE:raise ValueError('R007B bundle')
    with tempfile.TemporaryDirectory(prefix='p1-r007b-historia-') as tmp:
        with ZipFile(io.BytesIO(data)) as z:z.extractall(tmp)
        subprocess.run([sys.executable,'-I','-B','-S',str(Path(tmp)/'RDZEN_R007'/name),*args],check=True)
