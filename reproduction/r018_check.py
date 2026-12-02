"""Cross-check the four freshly generated R018 traces with the original collector."""
import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'r018'))
from odbior import collect, same


def check(sql, policy):
    raw={name:json.loads((folder/(name+'.json')).read_bytes())
         for name,folder in [('simple',sql),('expanded',sql),('polityka',policy),('dostep',policy)]}
    result=collect(raw)
    expected=json.loads((HERE.parent/'evidence/reference/r018.json').read_bytes())['expected']
    if not same(result,expected):
        raise ValueError('R018 joint result differs from the original frozen reference')
    print('All four fresh R018 traces passed the original joint collector.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sql',type=Path)
    parser.add_argument('policy',type=Path)
    args=parser.parse_args()
    check(args.sql,args.policy)

