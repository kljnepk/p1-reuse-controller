"""Run the frozen C82 measurement in a NEW directory, without touching C81."""
import argparse,shutil,subprocess,sys
from pathlib import Path

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);args=parser.parse_args()
    source=Path(__file__).resolve().parent.parent;out=Path(args.output).expanduser().resolve()
    if out.exists():raise SystemExit('STOP: output must be a new directory')
    out.mkdir(parents=True);shutil.copytree(source/'KOD',out/'KOD');shutil.copytree(source/'PROVENANCE',out/'PROVENANCE')
    commands=[['CHECK_PROTOCOL_C82.py',str(out/'PROTOCOL')],
              ['EXPERIMENT_C82.py','run','--code',str(out/'KOD'),'--work',str(out/'WORK')],
              ['AUDIT_C82.py',str(out)],['FALSIFY_AUDIT_C82.py',str(out)]]
    for name,*arguments in commands:
        with (out/(name+'.log')).open('x') as log:
            subprocess.run([sys.executable,'-I','-B','-S',str(out/'KOD'/name),*arguments],check=True,stdout=log,stderr=subprocess.STDOUT)
        print('PASS '+name,flush=True)
    print('RESULTS '+str(out/'ANALYSIS/AUDIT_C82.json'))

if __name__=='__main__':main()
