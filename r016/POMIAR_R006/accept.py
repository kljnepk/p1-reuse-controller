"""Machine-independent acceptance of paths, costs counted and labels. Raw host timings may differ."""
import argparse
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protocol import FEED,NATIVE,QUESTIONS,canonical,design,digest,requests
from audit import check,summarize

def signature(value):
    return digest(canonical(value).encode())

def evidence(result):
    check(result['source']==FEED and result['parent_native_sha256']==NATIVE and result['design_sha256']==signature(design()),'source, parent and design')
    check(set(result['questions'])==set(QUESTIONS),'questions')
    expected=dict(design=result['design_sha256'],source=FEED,parent=NATIVE,bindings=result['bindings'],
                  inventory_sha256=signature(result['inventory']),questions={})
    for name in QUESTIONS:
        item=result['questions'][name]
        check(item['summary']==summarize(item['runs']),'summary must follow actual paired timings')
        check(set(item['traces'])==set(item['semantics'])=={'P1','INDEX'},'two methods')
        summaries={}
        for arm in ('P1','INDEX'):
            records=item['semantics'][arm]
            physical=item['traces'][arm]
            check(signature(physical)==records['trace_sha256'] and len(physical)==records['origins']['TARGET'],'physical trace')
            check(records['full_csv_builds']==records['full_index_builds']==1 and records['verified']==records['verified_remote_publications']==len(requests()),'same preparation and final service')
            check(len(records['results'])==records['verified'] and sum(row['label']=='ALLOW' for row in records['results'])==records['positive'],'answer counts')
            check(signature([[x['id'],x['q'],x['label']] for x in records['results']])==records['labels_digest'],'answer identity')
            summaries[arm]=signature(records)
        check(item['semantics']['P1']['labels_digest']==item['semantics']['INDEX']['labels_digest'],'matched request answers')
        expected['questions'][name]=summaries
    history=result['history_diagnostic']
    check(sum(history['old_by_request'].values())==history['revalidated_old'] and set(history['old_by_request'])=={r for r,q in requests()}
          and history['requests']==history['client_result_reads']==len(requests())
          and history['matched_timed_trace_sha256']==result['questions']['all_stops']['semantics']['P1']['trace_sha256'],'isolated diagnostic run')
    expected['history_sha256']=signature(history)
    return expected

def qualify(result,expected):
    check(evidence(result)==expected,'native semantic evidence differs from reference')
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('result',type=Path)
    p.add_argument('reference',type=Path)
    args=p.parse_args()
    qualify(json.loads(args.result.read_text()),json.loads(args.reference.read_text()))
