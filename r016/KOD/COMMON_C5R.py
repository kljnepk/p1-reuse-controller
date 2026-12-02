"""C5R trust binding extends, rather than rewrites, the frozen graph contract."""
from pathlib import Path
import json
from COMMON_C5P import (AX,BOX,G1,PH,PO,PINS,POLICY,js,sha,dg,ck,valid,inside,graph,flow_ok,verify_range)
from COMMON_C5P import bundle as parent_bundle
RUNTIME_FILES = ('WORKER_C5R.py','CP_C5R.py','COMMON_C5R.py')
def bundle(code):
    code=Path(code)
    prior=parent_bundle(code)
    meta=json.loads((code/'DEPENDENCIES_C5R.json').read_text())
    for name,digest in meta['files'].items():
        ck(sha((code/name).read_bytes())==digest,'R_PARENT_DEPENDENCY_'+name)
    return dg({'parent_graph_bundle':prior,'c5r_runtime':{n:sha((code/n).read_bytes()) for n in RUNTIME_FILES}})
