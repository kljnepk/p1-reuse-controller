"""Rebuild the one-member import ZIP required by the original measurement scripts."""
import argparse
import io
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT=Path(__file__).resolve().parents[1]
NAME='POMIARY/RDZEN_R010/P1_R009_AUDYT_1-15.zip'


def archive():
    data=(ROOT/'reproduction/history/r009/odtworz.py').read_bytes()
    target=io.BytesIO()
    member=ZipInfo('odtworz.py',(2000,1,1,0,0,0))
    member.create_system=3
    member.external_attr=0o100644 << 16
    with ZipFile(target,'w') as stream:
        stream.writestr(member,data)
    return target.getvalue()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    content=archive()
    if args.output:
        with args.output.open('xb') as f:
            f.write(content)
    elif content!=(ROOT/'r016'/NAME).read_bytes():
        raise SystemExit('Rebuilt audit fixture differs')
    else:
        print('Reproducible single-module audit fixture.')

