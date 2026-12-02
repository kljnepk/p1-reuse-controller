"""Identify a developer handoff or verify the archive itself."""
from hashlib import sha256
from pathlib import Path
import json, sys
from zipfile import ZipFile

if __name__=='__main__':
    with ZipFile(sys.argv[0]) as z:
        m=json.loads(z.read('MANIFEST.json'))
        if len(z.namelist())!=len(m['files'])+1 or set(z.namelist())!=set(m['files'])|{'MANIFEST.json'}:
            raise ValueError('manifest')
        for name,h in m['files'].items():
            if sha256(z.read(name)).hexdigest()!=h:
                raise ValueError(name)
    print(m['release'],len(m['files']),'plików zweryfikowanych.')
    print('Kod wykonawczy: KOD/. Instrukcja odbioru na macOS i Linuksie: CZYTAJ_MNIE.md.')
