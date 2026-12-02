"""One entrypoint: retained reference profile or explicit native schema profile."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');a=p.parse_args();contract=json.loads((Path(a.work)/'PUBLIC_CONTRACT.json').read_text())
 if contract.get('profile')=='SCHEMA_NATIVE_C70':
  from CONTROLLER_SCHEMA_C70 import Controller
 else:
  from CONTROLLER_C6Z import Controller
 c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
if __name__=='__main__':main()
