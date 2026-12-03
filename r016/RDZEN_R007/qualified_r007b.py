"""Apply the original R007 acceptance and validate provenance of all twelve blocks."""
import argparse
import json
from pathlib import Path
import sys
import uuid

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import QUESTIONS,ROOT,SERIES,check,digest
from progress_r007b import checksum
from qualify import accept


def verify(result,reference):
    accept(result,reference)
    c=result['collection']
    identity=c['identity']
    check(c['binding']==checksum(identity) and identity['format']=='P1_RDZEN_R007B_BLOCK_V1' and
          identity['manifest']==digest((ROOT/'MANIFEST.json').read_bytes()) and
          identity['protocol']==result['protocol_sha256'],'release-bound measurement')
    check(all(identity[a]==result[b] for a,b in [('system','host'),('arch','arch'),('python','python'),('sqlite','sqlite')]),'host evidence')
    session=c['session']
    check(uuid.UUID(hex=session).hex==session,'invocation')
    blocks=c['blocks']
    targets=[(q,n) for q in QUESTIONS for n in range(1,len(SERIES)+1)]
    check([(s['question'],s['block']) for s in blocks]==targets,'all balanced blocks are present')
    for s in blocks:
        n=s['block']
        runs=result['questions'][s['question']]['runs'][(n-1)*3:n*3]
        check(s['runs_sha256']==checksum(runs) and all(uuid.UUID(hex=s[k]).hex==s[k] for k in ('session','id')),
              'run signatures and block identifiers')
    used={s['id'] for s in blocks}
    excluded=[a['id'] for a in c['excluded_attempts']]
    check(len(used)==len(blocks) and len(set(excluded))==len(excluded) and used.isdisjoint(excluded) and
          c['previous_blocks']==sum(s['session']!=session for s in blocks),'unique attempts and resume count')
    check(c['completed_phases']==['checks','regression'],'two additional acceptance phases')
    return result


if __name__=='__main__':
    sys.path.insert(0,str(HERE.parent/'RDZEN_R008'))
    from historia import run as run_archive
    run_archive(Path(__file__).name,sys.argv[1:])
