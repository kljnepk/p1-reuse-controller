"""40 bounded tests: 20 preserved delivery cases + 20 native selector/restore cases.
The selector fixture is in-memory, not a physical origin experiment.
"""
import copy,json,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CP_C5R import Configuration,source_catalog,plan,execute,dg,AX
from GATE_C5R import execute as gate_execute,deliver,payload,digest,js
from SELFTEST_C5Q import fixture,stored,ck,rejected
import SELFTEST_C5Q as delivered_tests

def setup():
    protocol=json.loads((Path(__file__).parent/'INPUTS/PROTOCOL_M3B.json').read_text())
    cfg=Configuration(protocol);r=cfg.request('MESH_2','SELF_E1',(65,28,29,True))
    n={'request':copy.deepcopy(r),'stage':'normalize','schema':'flow-request-v1','side_effect_free':True}
    context={'request':copy.deepcopy(r),'stage':'context','topology':cfg.spec('MESH_2'),
             'topology_sha256':dg(cfg.spec('MESH_2')),'side_effect_free':True}
    prepared=cfg.prepared(context)
    src={'id':'SELF_E1','source_id':'SELF_E1','request':r,'prepared':prepared,'epoch_id':'ep1','tenant':'MESH_2','states':[(1,n),(2,context)]}
    return protocol,cfg,src,source_catalog(src,'ep1',{1:'cp1',2:'cp2',3:'cp3'})

class FakeHTTP:
    def __init__(self,cfg):self.cfg=cfg;self.events=[]
    def call(self,service,payload):
        if service=='context':
            r=payload['request'];self.cfg.validate_request(r)
            ans={'request':r,'stage':'context','topology':self.cfg.spec('MESH_2'),'topology_sha256':dg(self.cfg.spec('MESH_2')),'side_effect_free':True}
        elif service=='prepare':ans=self.cfg.prepared(payload['contextual'])
        elif service=='opaque_origin':
            p=payload['prepared'];self.cfg.check_prepared(p)
            ck(payload['request']==p['request'] and payload['opaque_payload']==p['opaque_payload'],'DUAL_STUB')
            ans={'result':'ALLOW','node_version':self.cfg.p['version'],'side_effect_signature':self.cfg.p['side_effect_signature']}
        else:raise AssertionError('UNEXPECTED_SERVICE')
        self.events.append({'service':service,'payload':copy.deepcopy(payload),'response':copy.deepcopy(ans)})
        return ans

def selector_case(name):
    protocol,cfg,src,cat=setup();required=['amount'];changes={'amount':30};fault='NONE';expected=3
    if name=='balance_cp2':required=['balance'];changes={'balance':64};expected=2
    elif name=='delta_requires_cp2':required=['amount','balance','credit'];expected=2
    elif name=='old_version_cp1':required=['balance'];changes={'balance':64};fault='CP2_OLD_VERSION';expected=1
    elif name=='all_context_off':fault='ALL_BAD_CONTEXT';expected=0
    elif name=='stale_epoch_off':
        for cp in cat:cp['epoch']='old'
        expected=0
    elif name=='no_candidates_off':cat=[];expected=0
    elif name=='unsafe_cp3_cp2':cat[2]['safe']=False;expected=2
    elif name=='statehash_cp3_cp2':cat[2]['state_sha256']='0'*64;expected=2
    elif name=='topology_cp2_cp1':
        cat[1]['state']['topology_sha256']='0'*64;cat[1]['state_sha256']=dg(cat[1]['state'])
        required=['balance'];changes={'balance':64};expected=1
    elif name=='dual_corrupt_cp3_cp2':
        cat[2]['state']['opaque_payload']['amount']=28;cat[2]['state_sha256']=dg(cat[2]['state']);expected=2
    elif name=='derived_corrupt_cp3_cp2':
        cat[2]['state']['flow_graph']['edges'][0][2]+=1;cat[2]['state']['graph_sha256']=dg(cat[2]['state']['flow_graph'])
        cat[2]['state_sha256']=dg(cat[2]['state']);expected=2
    elif name=='trace_corrupt_cp3_cp2':cat[2]['trace']=cat[2]['trace'][:-1];expected=2
    elif name=='unknown_fields':required=['private_field'];changes={'private_field':1}
    elif name=='empty_fields':required=[]
    elif name=='bool_changes':changes={'amount':True}
    elif name=='undeclared_changes':changes={'balance':66}
    elif name.startswith('probe_'):
        http=FakeHTTP(cfg)
        if name=='probe_cp2_rebuild':required=['balance'];changes={'balance':66};expected=2
        elif name=='probe_cp1_replay':required=['balance'];changes={'balance':66};fault='CP2_OLD_VERSION';expected=1
        record,answer=execute(protocol,src,cat,required,changes,fault,http)
        ck(answer['stage']==expected and [x['service'] for x in http.events]=={1:['context','prepare','opaque_origin'],2:['prepare','opaque_origin'],3:['opaque_origin']}[expected],name)
        final=answer['prepared'];ck(final['request']['amount']==final['opaque_payload']['amount'],'DUAL_FINAL')
        if expected==3:ck(final['flow_graph']==src['prepared']['flow_graph'] and final['request']['amount']==30,name)
        else:ck(final['flow_graph']!=src['prepared']['flow_graph'] and final['request']['balance']==final['opaque_payload']['balance']==66,name)
        return
    elif name!='amount_cp3':raise AssertionError('UNKNOWN_CASE_'+name)
    if name in {'unknown_fields','empty_fields','bool_changes','undeclared_changes'}:
        rejected(lambda:plan(protocol,src,cat,required,changes,fault));return
    adapter,branch,store,chosen,record=plan(protocol,src,cat,required,changes,fault)
    ck((chosen['stage_index'] if chosen else 0)==expected,name)
    ck(len(store.events)==1,name+'_SELECTION_RECORDED')

def main():
    # Bind preserved test functions to the current delivery implementation only.
    # No production code or parent source file is changed.
    delivered_tests.deliver=deliver;delivered_tests.execute=gate_execute
    delivered_tests.main()
    cases=['amount_cp3','balance_cp2','delta_requires_cp2','old_version_cp1','all_context_off','stale_epoch_off','no_candidates_off',
           'unsafe_cp3_cp2','statehash_cp3_cp2','topology_cp2_cp1','dual_corrupt_cp3_cp2','derived_corrupt_cp3_cp2','trace_corrupt_cp3_cp2',
           'unknown_fields','empty_fields','bool_changes','undeclared_changes','probe_cp3_dual','probe_cp2_rebuild','probe_cp1_replay']
    for name in cases:selector_case(name)
    print('C5R_SELFTEST=40_OF_40_PASS',flush=True)
    print(js({'status':'PASS_SELFTEST_C5R','delivery_cases':20,'selector_cases':cases,'physical_origin_calls':0}),flush=True)
if __name__=='__main__':main()
