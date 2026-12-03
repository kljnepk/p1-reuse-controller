"""Generate exactly three unscreened seeds after freezing all sources."""
import secrets, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from PROTOCOL_C75 import source_check, read, write, sha, js, ck
from GENERATE_C72 import generate

if __name__ == '__main__':
    code = Path(__file__).resolve().parent
    source_check(code)
    ck(not (code/'CHALLENGE_C75.json').exists(), 'NO_REGENERATION')
    seeds = [secrets.token_hex(24) for _ in range(3)]
    datasets = []
    for i,seed in enumerate(seeds):
        d = generate(code, code/'ENGINE_FREEZE_C72.json', seed)
        datasets.append({'id':'SEED_'+str(i), 'challenge':d, 'sha256':sha(js(d).encode())})
    out = {'protocol':read(code/'PREREG_C75.json'),
           'freeze_sha256':sha((code/'SOURCE_FREEZE_C75.json').read_bytes()),
           'screened_seeds':0, 'external_private_benchmark':False, 'datasets':datasets}
    write(code/'CHALLENGE_C75.json', out)
    print(js({'seeds':seeds, 'worlds':12, 'variants':60, 'engine_changes':0}))
