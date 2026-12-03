"""Retain R004/5 gates and check the deliberate change to the third file copy."""
import argparse, json, sys, tempfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'RDZEN_R005'))
import uruchom as old
from audyt import direct_read, rows
from odbior import canonical_sha


def replacement(folder):
    cfg=old.contract('replacement')
    folder.mkdir()
    old.save(folder/'PUBLIC_CONTRACT.json',cfg)
    bank=folder/'PRIVATE/pliki'
    job={'profile':'file_read_R005','folder':str(bank),'bank_id':'R005_FIXED_NINE_FILES'}
    outputs=[]
    with old.workers(old.CODE,folder,cfg['schema'],job):
        original=old.materialize(bank)
        old.controller(folder)
        initial=old.parent_state(folder)
        for rid,q in old.requests('replacement'):
            old.enqueue(folder,rid,q)
            if rid=='dispute':
                old.controller(folder,'CLARIFICATION_DURABLE')
            old.controller(folder)
            item=old.output(folder,rid)
            old.require(direct_read(bank,q)==(item['label'],item['read']),'direct file bytes '+rid)
            outputs.append(item)
        old.require(initial==old.parent_state(folder) and {p.name:old.sha(p.read_bytes()) for p in bank.iterdir()}==original,
                    'parents, source and fixtures')
        targets=rows(folder/'LIVE_TARGET/PHYSICAL.sqlite','SELECT id,receipt FROM origins ORDER BY seq')
        for row in targets:
            r=json.loads(row['receipt'])
            old.require(direct_read(bank,r['coord'])==(r['label'],r['read_evidence']),'physical read '+row['id'])
        wrong=[r['id'] for r in outputs for e in r['effects'] if not e['matches_verification']]
        short=next(r for r in outputs if r['id']=='short-copy')
        old.require(wrong==['training'] and short['label']=='DENY' and short['read']['returned']==1 and
                    short['effects']==[] and short['mode']=='PHYSICAL_FALLBACK','read of third file')
        repaired=[json.loads(x['data']) for x in rows(folder/'MACHINE.sqlite','SELECT data FROM l_repairs')]
        old.require(len(repaired)==2 and set(repaired[1]['r009_sides'])=={'E1','E2'},'real second repair')
        before=old.ledger(folder)
        old.controller(folder)
        old.require(old.ledger(folder)==before,'idempotent restart')
    return dict(verified=len(outputs),target=len(targets),wrong=wrong,short=short['read'],previous_wrong=['training','short-copy'],
                clarification_kill=1,stage=before['mode'] if 'mode' in before else 'completed')


def run():
    ref=json.loads((ROOT/'POMIARY/RDZEN_R005/ODBIOR.json').read_text())
    with tempfile.TemporaryDirectory(prefix='p1-r009-legacy-') as temp:
        base=Path(temp)
        unchanged=[]
        for name in old.SCENARIOS:
            if name=='replacement':
                continue
            print('R009 regresja '+name,flush=True)
            case=old.run_case(base/name,name)
            case['audit']=old.audit(base/name,name,case)
            old.require(canonical_sha(case)==ref['cases'][name]['evidence_sha256'],'legacy raw trace '+name)
            unchanged.append(name)
        special=replacement(base/'replacement')
        comparison=old.compare(base)
        old.require(canonical_sha(comparison)==canonical_sha(ref['prior_comparison']),'R004/R005 checkpoint behavior')
        r004=old.regression(base)
        old.require(r004==ref['regression'],'R004 profiles')
        return dict(earlier_exact=unchanged,third_file=special,original_R004=r004)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wynik',type=Path,required=True)
    a=p.parse_args();old.save(a.wynik,run())
