import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import IMAC_SHA,PROTOCOL,QUESTIONS,ROOT,SERIES,canonical,check,digest,parent_result,summary
sys.path.append(str(ROOT/'RDZEN_R005'))
from odbior import semantics as scenario_evidence

def regression_evidence(measured):
    prior=json.loads((ROOT/'POMIARY/RDZEN_R005/ODBIOR.json').read_text())
    current=scenario_evidence(measured)
    check(measured['summary']==current,'recompute R005 semantic evidence')
    old=prior['source']
    expected=dict(old)
    expected['CONTROLLER_C81.py']=digest((ROOT/'KOD/CONTROLLER_C81.py').read_bytes())
    check(current['source']==expected,'only controller source changed among original R005 files')
    check({k:v for k,v in prior.items() if k!='source'}=={k:v for k,v in current.items() if k!='source'},'R005 cases, results, faults and R004 regression')
    return current

def evidence(result):
    native=parent_result()
    check(result['protocol_sha256']==digest(canonical(PROTOCOL).encode()) and result['parent_imac_sha256']==IMAC_SHA,'design and native R006')
    check(set(result['questions'])==set(QUESTIONS),'two questions')
    compact={}
    for q in QUESTIONS:
        item=result['questions'][q]
        check(summary(item['runs'])==item['summary'],'actual timings and paired comparisons')
        check(set(item['evidence'])==set(SERIES[0]),'three independent arms')
        for arm,summary_record in item['evidence'].items():
            old=native['questions'][q]['semantics']['INDEX' if arm=='INDEX' else 'P1']
            expected=dict(semantics_sha256=digest(canonical(old).encode()),trace_sha256=old['trace_sha256'],
                          verified=old['verified'],early=old['early_after_training'],wrong=old['wrong_effects'],target_origins=old['origins']['TARGET'])
            check(summary_record==expected,'labels, trace, wrong effects and paid observations')
            check(all(r['evidence']==expected['semantics_sha256'] and r['trace_sha256']==expected['trace_sha256']
                      for r in item['runs'] if r['arm']==arm),'observed trace per timed run')
        compact[q]=item['evidence']
    counters=result['checks']['reconstructions']
    for arm,wanted in [('R006',1485),('R007',0)]:
        a=counters[arm]
        check(a['existing']==wanted==sum(a['old_by_id'].values()) and a['client']==a['initial_builds']==55
              and a['inside_stored']==55+wanted,'independent call accounting')
    cases=regression_evidence(result['regression'])
    return dict(protocol=result['protocol_sha256'],parent=IMAC_SHA,bindings=result['bindings'],questions=compact,
                checks_sha256=digest(canonical(result['checks']).encode()),regression_sha256=digest(canonical(cases).encode()))

def accept(result,reference):
    check(evidence(result)==reference,'R007 host-independent acceptance')
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('result',type=Path)
    parser.add_argument('reference',type=Path)
    args=parser.parse_args()
    accept(json.loads(args.result.read_text()),json.loads(args.reference.read_text()))
