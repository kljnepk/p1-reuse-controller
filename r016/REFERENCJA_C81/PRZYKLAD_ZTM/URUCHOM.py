"""Przykład użycia pełnego sterownika P1 na zamrożonym rozkładzie, bez internetu."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit
import experiment

def demo(root):
    code=root/'KOD_ROBOCZY'
    work=root/'ACTIVE'
    experiment.prepare(HERE.parent/'KOD',code)
    experiment.run(code,work,'ACTIVE')
    measured=audit.audit_arm(work,audit.read(HERE/'SNAPSHOT.json'),audit.read(HERE/'REQUESTS.json'),
                             audit.read(root/'BINDING.json'))
    expected=audit.read(HERE/'RESULT.json')['arms']['ACTIVE']
    actual={k:measured[k] for k in ('verified_correct','target_calls','wrong_committed_effects','all_http_including_admin',
                                    'decision_methods','repairs','subset_stages','grid_checks')}
    if actual!={k:expected[k] for k in actual}:
        raise RuntimeError('Wyniki różnią się od opublikowanego pomiaru C83T')
    (root/'ODBIOR_PRZYKLADU.json').write_text(json.dumps(actual,sort_keys=True,indent=2)+'\n')
    print('P1_PRZYKLAD=PASS. Poprawne 99/99, wywołania usługi 129, błędne wcześniejsze skutki 2')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--wynik',type=Path,help='utwórz nowy katalog na bazy i podsumowanie')
    args=p.parse_args()
    if args.wynik:
        root=args.wynik.expanduser().resolve()
        root.mkdir(parents=True,exist_ok=False)
        demo(root)
        print('WYNIK='+str(root))
    else:
        with tempfile.TemporaryDirectory(prefix='p1-demo-') as folder:
            demo(Path(folder))
