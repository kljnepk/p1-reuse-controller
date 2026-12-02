"""Pure positive/negative checks. No network, user state or hidden test data."""
from pathlib import Path
import copy,json,sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from COMMON_C5P import BOX,G1,POLICY,dg,valid,inside,graph,flow_ok,verify_range,bundle
from H_C5O import family,E1,E2,predict,choose
from GATE_C5P import includes
code=Path(__file__).resolve().parent
sys.path.insert(0,str(code/'native_src/frozen'))
from SOLVER_R062A import solve
p=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=p['profile_definitions']['MESH_2'];binding=bundle(code)
x={'balance':68,'credit':28,'amount':30,'vip':True};g=graph(spec,x);f=solve(g)
math={'kind':'NATIVE_GRAPH_FEASIBLE_FLOW_AND_PINNED_POLICY','tenant':'MESH_2','bundle_sha':binding,'box':BOX,'old_g1':G1,
      'g1_sha':dg(G1),'topology_sha':dg(spec),'policy_sha':dg(POLICY),'lower_graph':g,'edge_flows':f['edge_flows'],'flow_value':f['max_flow']}
n=0
def check(value):
    global n
    n+=1
    if not value:raise AssertionError('SELFTEST_C5P_'+str(n))
def reject(fn):
    try:fn()
    except (ValueError,KeyError,TypeError,IndexError):check(True)
    else:check(False)
check(len(family())==49);check(len({h['id'] for h in family()})==49)
h={'kind':'REL','b':65,'t':61};check(predict(h,E1)=='ALLOW');check(predict(h,E2)=='DENY')
hs=[h for h in family() if predict(h,E1)=='ALLOW' and predict(h,E2)=='DENY']
check(len(hs)==28);check(choose(hs,{dg(E1),dg(E2)}) is not None)
check(g['n']==133);check(len(g['edges'])==723);check(f['max_flow']>=30)
check(flow_ok(g,f['edge_flows'],f['max_flow']));check(verify_range(math,p,binding))
check(all(G1[k][0]<=BOX[k][0]<=BOX[k][1]<=G1[k][1] for k in ('balance','credit','amount')))
check(inside(x,BOX));check(includes(G1,x));check(not inside({**x,'balance':71},G1))
for field,value in [('balance',True),('credit','28'),('amount',-1),('vip',False)]:reject(lambda field=field,value=value:valid({**x,field:value}))
reject(lambda:valid({**x,'extra':1}))
for tag in ('bundle','g1','topology','policy','value','capacity','conservation','duplicate','lower_graph','range'):
    m=copy.deepcopy(math)
    if tag=='bundle':m['bundle_sha']='bad'
    elif tag=='g1':m['g1_sha']='bad'
    elif tag=='topology':m['topology_sha']='bad'
    elif tag=='policy':m['policy_sha']='bad'
    elif tag=='value':m['flow_value']+=1
    elif tag=='capacity':m['edge_flows'][0][2]+=1000
    elif tag=='conservation':m['edge_flows'][-1][2]-=1
    elif tag=='duplicate':m['edge_flows'].append(m['edge_flows'][0])
    elif tag=='lower_graph':m['lower_graph']['edges'][0][2]+=1
    else:m['box']['balance'][1]=71
    reject(lambda m=m:verify_range(m,p,binding))
print('C5P_SELFTEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
