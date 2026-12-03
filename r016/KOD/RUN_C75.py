"""Paired fresh inputs, frozen inherited runners, sequential timing."""
import argparse, os, signal, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from PROTOCOL_C75 import challenge_check, location, write, ck, VARIANTS

def run(work, code):
    work=Path(work).resolve();code=Path(code).resolve()
    c,_=challenge_check(code);ck(not work.exists(),'NEW_MEASUREMENT_REQUIRED')
    work.mkdir(parents=True);(work/'FROZEN_INPUTS').mkdir()
    (work/'CHALLENGE_C75.json').write_bytes((code/'CHALLENGE_C75.json').read_bytes())
    for si,d in enumerate(c['datasets']):
        challenge=work/'FROZEN_INPUTS'/(d['id']+'.json');write(challenge,d['challenge'])
        for wi,w in enumerate(d['challenge']['worlds']):
            order=list(VARIANTS)
            if (si+wi)%2: order[:2]=order[1::-1]
            for variant in order:
                dest,arm,revision=location(work,d['id'],w['id'],variant)
                log=work/(d['id']+'_'+w['id']+'_'+variant+'.log')
                runner=code/('RUN_MEASUREMENT_'+revision+'.py')
                with log.open('xb') as out:
                    p=subprocess.Popen([sys.executable,'-I','-B','-S',str(runner),
                        '--code',str(code),'--work',str(dest),'--challenge',str(challenge),
                        '--world',w['id'],'--arm',arm],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
                    try: rc=p.wait(timeout=1200)
                    except subprocess.TimeoutExpired:
                        os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('C75_RUNNER_TIMEOUT_'+variant)
                ck(rc==0,'RUNNER_FAILURE_'+d['id']+'_'+w['id']+'_'+variant+'_'+log.read_text()[-1200:])
                print('C75_ARM='+d['id']+'_'+w['id']+'_'+variant+'_RECORDED',flush=True)
    challenge_check(code)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
