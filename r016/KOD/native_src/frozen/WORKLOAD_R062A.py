"""Prospectively fixed, generated layered flow networks, not production traces.
No measured latency or output label is used to choose sizes, seeds or requests.
"""
from __future__ import annotations
import hashlib,json,random
from pathlib import Path

ID='R062A_P1_FULL_CYCLE_COST_20261020_R001'
ARMS=('ORIGIN','EXACT_CACHE','PREPARED_CERT_CACHE','VERSION_SPACE','P1_SINGLE','P1_BQC','P1_SINGLE_FULL')
RAW=('balance','credit','amount','vip')

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(canon(x).encode()).hexdigest()

def network(seed,layers,width):
    """Two variable ingress links, real multilayer fabric, shared egress.
    Each layer has width vertex-disjoint channels of capacity >=20 plus
    random cross-links. Width>=16 admits up to 300 before the shared egress.
    This is an explicitly structured benchmark, NOT an opaque real dataset.
    """
    rng=random.Random(seed)
    gate=3+layers*width;sink=gate+1
    edges=[[0,1,{'field':'balance'}],[0,2,{'field':'credit','gate':'vip'}]]
    for head in (1,2):
        for j in range(width):edges.append([head,3+j,rng.randint(20,80)])
    for level in range(layers-1):
        for j in range(width):
            dest={j}
            while len(dest)<6:dest.add(rng.randrange(width))
            for k in sorted(dest):edges.append([3+level*width+j,3+(level+1)*width+k,rng.randint(20,80)])
    for j in range(width):edges.append([3+(layers-1)*width+j,gate,rng.randint(20,80)])
    ceiling=61+int(hashlib.sha256(('R062A_EGRESS:'+str(seed)).encode()).hexdigest()[:8],16)%79
    edges.append([gate,sink,ceiling])
    return {'n':sink+1,'source':0,'sink':sink,'edges':edges}

def stream(seed,length=192):
    # Sources are explicitly charged separately by EVERY arm.
    # Fixed triggers exercise both original classes without providing a repair.
    rows=[[40,25,60,True],[190,10,150,True],
          [35,35,60,True],[20,10,60,True],[70,0,60,False],
          [180,0,170,False],[0,100,100,True],[100,100,200,True]]
    rng=random.Random(seed^0x620A)
    while len(rows)<length:
        i=len(rows)
        if i%4==0:  # exact repeats: make exact-key caching genuinely competitive
            row=list(rows[rng.randrange(len(rows))])
        elif i%4==1: # same capacities, different demand: certify/cache max-flow
            base=rows[rng.randrange(len(rows))]
            row=[base[0],base[1],rng.randrange(201),base[3]]
        else:
            row=[rng.randrange(201),rng.randrange(101),rng.randrange(201),bool(rng.randrange(2))]
        rows.append(row)
    return rows

def make():
    tasks=[]
    for index,(seed,layers,width) in enumerate(((620201,8,16),(620202,12,32))):
        spec=network(seed,layers,width)
        tasks.append({'id':'MESH_'+str(index+1),'seed':seed,'layers':layers,'width':width,
                      'spec':spec,'spec_sha256':sha(spec),'source_states':[[25,0,70,False],[190,0,60,False]],
                      'requests':stream(seed)})
    order=list(ARMS);random.Random(620203).shuffle(order)
    return {'id':ID,'tasks':tasks,'arm_orders':[order,list(reversed(order))]}

def protocol():
    validation=json.loads((Path(__file__).resolve().parent/'VALIDATION_R060C.json').read_text())
    # Whole-range validation for the ALLOW class; not tuned to either actual cap.
    validation['allow_unanimous']=[[150,20,30,False],[160,10,50,True],
                                  [180,30,160,False],[190,90,180,True]]
    return {'id':ID,'version':'flow-cost-v1','side_effect_signature':'pure-flow-cost-v1',
            'limits':{'http_calls':1600,'cycles':80,'selection_probes':24},
            'sampled_audit_percent':20,'validation_states':validation,
            'sources':[[25,0,70,False],[190,0,60,False]],'requests_per_task':192,
            'checkpoints_at':[32,64,128,192],
            'input_generation':'WORKLOAD_R062A.make() fixed graph/stream seeds; source EA adjusted during technical QA to preserve admissible proper subsets; development pilot, not blind',
            'cold_start':'new process, empty method caches and empty P1 registry; E1 and EA included',
            'audit_policy':'P1 INITIAL root always audited; otherwise index<8 or deterministic SHA256 20%; same schedule in checkpoint/full arms',
            'delivery':'audit result replaces provisional reuse BEFORE delivery; never erase provisional mistakes; unaudited mistakes fail quality gate',
            'primary_timing':'from method construction to completion of all work, including source calls, probes, H, staging, validation, operational audits, state persistence and evidence instrumentation; excludes process teardown and offline auditor; both separately reported',
            'main_baselines':['ORIGIN','EXACT_CACHE','PREPARED_CERT_CACHE','VERSION_SPACE'],
            'information_tiers':{'black_box':['ORIGIN','EXACT_CACHE','VERSION_SPACE','P1_SINGLE','P1_BQC','P1_SINGLE_FULL'],
                                 'white_box':['PREPARED_CERT_CACHE']},
            'white_box_note':'Certificate baseline may inspect graph and paid max-flow/cut witness. P1 only sees labels. This is a practical stronger reference, not an identical-information comparison.',
            'ablation':'P1_SINGLE_FULL replays each selected probe from start, same selection and labels; no extra FULL_EQUIVALENCE inside measured arms',
            'correctness_gate':'zero wrong DELIVERED answers in each measured arm; provisional errors and corrections counted separately',
            'gain_gate':'candidate only if delivered errors=0, full task wall <=0.90 of EVERY quality-qualified baseline in BOTH tasks; not a statistical or universal claim',
            'checkpoint_gate':'identical query/observation sequence and final H in P1_SINGLE vs P1_SINGLE_FULL; report actually measured wall and HTTP deltas',
            'scope_limits':['structured generated meshes; no production dataset','two instances, one execution per arm; no population inference',
                            'frozen grammar, no historical learned states; known development family not blind','no LAN/fault tolerance claim','short fixed horizon; do not extrapolate a universal break-even time'],
            'resources':{'runner_seconds':900,'audit_seconds':300,'arm_seconds':110,'http_per_arm':1600,
                         'max_total_output_bytes':1200000000,'max_result_file_bytes':180000000,
                         'max_graph_nodes':1000,'max_graph_edges':10000},
            'source_urls':['https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.flow.dinitz.html',
                           'https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.flow.minimum_cut.html',
                           'https://docs.python.org/3/library/time.html']}

def arm_protocol(task,p):
    return {**p,'profile_definitions':{task['id']:task['spec']},'tenants':{task['id']:task['id']}}
