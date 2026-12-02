"""R007 experiment contract. All existing R006 user requests, workers, oracle and client are reused."""
import itertools
import json
from pathlib import Path
import shutil
import statistics
import sys
import zipfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
OLD_HARNESS=ROOT/'POMIAR_R006'
sys.path[:0]=[str(OLD_HARNESS),str(ROOT/'CI_GIT')]
from protocol import FEED,QUESTIONS,canonical,contract,design,digest,requests
from audit import check
from accept import qualify
from overlay import materialize
from run_ci import workers

ZIP_PARENT='bb35de1f4df3e0c6ca5e7c7197dd2d33a806a74aecd2d2053726ec260e7c9e17'
IMAC_SHA='00633cdc6f0cb109097bccb3e8e4dac8f17de4299f4081952ab1fe74c4e0732b'
PARENT_CODE='08286d60ff76710d2e186533574ab7c629af90e82f5fb6d18f15904fc160287b'
SERIES=(('R006','R007','INDEX'),('INDEX','R007','R006'),('R007','INDEX','R006'),
        ('R006','INDEX','R007'),('INDEX','R006','R007'),('R007','R006','INDEX'))
PROTOCOL={'parent_design':digest(canonical(design()).encode()),'series':SERIES,'decision_fraction':0.05,
          'clock':'Same R006 client and end-to-end clock. New application storage for each arm; compressed archive in system cache. Diagnostics outside clock.',
          'comparison':'Paired ratio within each block. A descriptive time win requires all six differences in the same direction and median paired saving >=5%. Correctness is independent of clock direction.'}

def parent_result():
    folder=ROOT/'POMIARY/POMIAR_R006'
    archive=folder/'IMAC_R006.zip'
    check(digest(archive.read_bytes())==IMAC_SHA,'native parent ZIP')
    with zipfile.ZipFile(archive) as z:
        check(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'native contents')
        raw=z.read('WYNIK_NATYWNY.json')
        receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
        check(receipt['package_sha256']==ZIP_PARENT and receipt['native_sha256']==digest(raw),'parent developer and raw results')
        native=json.loads(raw)
    qualify(native,json.loads((folder/'ODBIOR.json').read_text()))
    return native

def versions(base):
    current=base/'R007';old=base/'R006'
    binding=materialize(ROOT/'KOD',current)
    shutil.copytree(current,old)
    historic=ROOT/'POMIARY/POMIAR_R006/KONTROLER_R006.py'
    check(digest(historic.read_bytes())==PARENT_CODE,'original controller')
    shutil.copyfile(historic,old/'CONTROLLER_C81.py')
    (old/'RESULT_REVIEW_R007.py').unlink()
    return {'R006':old,'R007':current,'INDEX':old},dict(binding,controller_R006=PARENT_CODE,
            controller_R007=digest((current/'CONTROLLER_C81.py').read_bytes()),review=digest((current/'RESULT_REVIEW_R007.py').read_bytes()))

def workdir(path,question):
    path.mkdir()
    cfg=contract(question)
    (path/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
    job={'profile':'gtfs_R006','question':question,'feed':str(OLD_HARNESS/'GTFS.zip'),'folder':str(path/'PRIVATE')}
    return cfg,job

def summary(runs):
    check(len(runs)==3*len(SERIES),'all 18 runs per question')
    ratios={k:[] for k in ('R006','INDEX')}
    stages={arm:[] for arm in SERIES[0]}
    for n,order in enumerate(SERIES,1):
        samples=runs[(n-1)*3:n*3]
        check(tuple(r['arm'] for r in samples)==order and all(r['block']==n for r in samples),'balanced order')
        times={}
        for r in samples:
            m=r['ns']
            check(set(m)=={'total','through_training','after_training','unpack','index'} and all(type(v) is int and v>0 for v in m.values()),'positive durations')
            check(m['total']==m['through_training']+m['after_training'] and m['unpack']+m['index']<m['through_training'],'clock boundaries')
            times[r['arm']]=m['total'];stages[r['arm']].append(m)
        for other in ratios:
            ratios[other].append(times['R007']/times[other])
    metrics={}
    for other,values in ratios.items():
        savings=[1-v for v in values];reverse=[1-1/v for v in values]
        winner='INCONCLUSIVE'
        if min(savings)>0 and statistics.median(savings)>=0.05:
            winner='R007'
        if min(reverse)>0 and statistics.median(reverse)>=0.05:
            winner=other
        metrics[other]=dict(r007_saving_by_pair=savings,median_r007_saving=statistics.median(savings),winner=winner,
                            pairs_faster_r007=sum(v<1 for v in values))
    medians={arm:{k:statistics.median(v[k] for v in rows)/1e9 for k in rows[0]} for arm,rows in stages.items()}
    return {'median_seconds':medians,'comparisons':metrics}
