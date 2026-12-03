"""Replay all twelve C75 worlds with C76 full P1; parent baselines stay recorded."""
import argparse,json,subprocess,sys,os,signal
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from PROTOCOL_C75 import read,write,sha,js,ck,challenge_check

def check(code):
    code=Path(code);f=read(code/'SOURCE_FREEZE_C76.json')
    ck(len(f['parent_files_sha256'])==553 and all(sha((code/n).read_bytes())==v for n,v in f['parent_files_sha256'].items()),'76_PARENT_553')
    ck(all(sha((code/n).read_bytes())==v for n,v in f['current_production_sha256'].items()),'76_FROZEN_PRODUCTION')
    c,_=challenge_check(code);ck(sha((code/'CHALLENGE_C75.json').read_bytes())==f['challenge_c75_sha256'],'76_SAME_INPUTS')
    return c,f
def run(work,code):
    work=Path(work).resolve();code=Path(code).resolve();c,_=check(code);ck(not work.exists(),'76_NEW_WORK');work.mkdir(parents=True);(work/'INPUTS').mkdir()
    (work/'CHALLENGE_C75.json').write_bytes((code/'CHALLENGE_C75.json').read_bytes())
    for d in c['datasets']:
        challenge=work/'INPUTS'/(d['id']+'.json');write(challenge,d['challenge'])
        for w in d['challenge']['worlds']:
            log=work/(d['id']+'_'+w['id']+'.log')
            with log.open('xb') as out:
                p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'RUN_MEASUREMENT_C77.py'),'--code',str(code),'--work',str(work/d['id']/w['id']/'P1'),'--challenge',str(challenge),'--world',w['id'],'--arm','P1'],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
                try:rc=p.wait(timeout=1200)
                except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('C76_SUITE_TIMEOUT')
            ck(rc==0,'76_RUN_'+d['id']+'_'+w['id']+'_'+log.read_text()[-2000:]);print('C77_ARM='+d['id']+'_'+w['id']+'_RECORDED',flush=True)
    check(code)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
