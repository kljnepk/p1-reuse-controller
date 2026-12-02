"""Independent reconstruction; deliberately does not import selector or native Adapter."""
import copy,hashlib,json
AX=('balance','credit','amount')
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def ck(ok,why):
    if not ok:raise AssertionError('AUDIT_SELECT_C5R_'+why)

def verify(req,r,cps,sources,protocol):
    ck(req['kind']=='SELECT_RESUME','REQUEST_KIND')
    required=req['required_fields'];changes=req['changes'];sel=r['selection'];epoch=req['epoch']
    ck(type(required) is list and required==sorted(set(required)) and set(required)<=set(AX) and required,'FIELDS')
    ck(type(changes) is dict and changes and set(changes)<=set(required) and all(type(v) is int and 0<=v<=10000 for v in changes.values()),'CHANGES')
    ck(sel['required_fields']==required and sel['fixture']==req['fixture'] and sel['engine']=='FROZEN_FLOW_ADAPTER_CHECK_PROBE_AND_INHERITED_SELECT','HEADER')
    src=sources.get(dg(req['coord']))
    if src is None:
        ck(sel['source'] is None and sel['selected'] is None and sel['candidates']==sel['catalog']==[] and sel['error']=='NO_CURRENT_EPOCH_E1_SOURCE','ABSENT_SOURCE_DENIAL')
        ck(r['kind']=='CP_DENIED' and r['wire_end']+1==r['wire_start'],'ABSENT_SOURCE_NO_EXECUTION')
        return 0
    ck(sel['source']==src['source_request']['request_id'] and sel['branch']=='CURRENT_E1_BRANCH','SOURCE')
    cpmap={int(item['response']['stage'][-1]):item['response'] for (ep,tid),item in cps.items()
           if ep==epoch and item['response']['source_sha']==dg(req['coord'])}
    ck(set(cpmap)=={1,2,3},'COMPLETE_SOURCE_CATALOG')
    fixture=req['fixture'];ck(fixture in ('NONE','CP2_OLD_VERSION','ALL_BAD_CONTEXT'),'FIXTURE')
    expected=[];eligible=[];reasonlists={}
    for stage in (1,2,3):
        cp=cpmap[stage];st=copy.deepcopy(cp['state']);reasons=[]
        if fixture=='CP2_OLD_VERSION' and stage==2:st['request']['node_version']='INJECTED_OLD_VERSION'
        if fixture=='ALL_BAD_CONTEXT':st['request']['execution_context']='INJECTED_BAD_CONTEXT'
        mutable=list((*AX,'vip')) if stage<3 else ['amount']
        trace=[{'stage_index':i,'stage_name':('normalize','context','pre_origin')[i-1],
                'network_service_invocation':True,'side_effect_free':True,
                'mutable_fields':list((*AX,'vip')) if i<3 else ['amount']} for i in range(1,stage+1)]
        expected.append({'checkpoint_id':cp['ticket_id'],'request_id':src['source_request']['request_id'],
          'epoch':epoch,'stage_index':stage,'stage_name':trace[-1]['stage_name'],'state':st,
          'trace':trace,'safe':True,'state_sha256':dg(st),'mutable_fields':mutable})
        same=st['request']==src['source_request']
        context_ok=(st['request']['node_version']==protocol['version'] and
                    st['request']['execution_context']==src['source_request']['execution_context'])
        fields_ok=set(required)<=set(mutable)
        if not same:reasons.append('WRONG_E1_PROVENANCE')
        if not context_ok:reasons.append('INVALID_CHECKPOINT:FLOW_CONTEXT_VERSION')
        elif stage==3 and set(required)-{'amount'}:reasons.append('REPREPARE_REQUIRED_FOR_DERIVED_GRAPH')
        if not fields_ok:reasons.append('DECLARED_FIELDS')
        reasonlists[stage]=sorted(reasons)
        if same and context_ok and fields_ok:eligible.append(stage)
    ck(sel['catalog']==expected,'SOURCE_CATALOG_RECONSTRUCTION')
    candidates=sel['candidates'];ck([c['stage'] for c in candidates]==[3,2,1],'LATEST_SEARCH_ORDER')
    for c in candidates:
        stage=c['stage'];source=expected[stage-1]
        ck(c=={'checkpoint_id':source['checkpoint_id'],'stage':stage,'safe':True,
               'state_hash':source['state_sha256'],'reasons':reasonlists[stage]},'CANDIDATE_LEGALITY')
    stage=max(eligible) if eligible else 0
    chosen=expected[stage-1]['checkpoint_id'] if stage else None
    ck(sel['selected']==chosen,'LATEST_LEGAL_NOT_JUST_ANY_LEGAL')
    ck(sel['error']==(None if stage else 'NO_LEGAL_E1_CHECKPOINT'),'REFUSAL')
    if not stage:
        ck(r['kind']=='CP_DENIED' and r['wire_start']==r['wire_end']+1,'NO_HTTP_ON_REFUSAL')
    else:
        ck(r['kind']=='ORIGIN' and r['mode']=='CP'+str(stage) and r['checkpoint_id']==chosen,'EXECUTION_SELECTED_STAGE')
        pt={k:src['source_request'][k] for k in (*AX,'vip')};pt.update(changes)
        ck(r['coord']==pt and all(r['source_request'][k]==v for k,v in pt.items()) and r['dual_rebound'] is True,'RESTORED_FIELDS')
        if stage==3:
            expected_pre=copy.deepcopy(cpmap[3]['state']);expected_pre['request'].update(changes);expected_pre['opaque_payload'].update(changes)
            ck(r['prepared']==expected_pre and r['prepared_reconstructed'] is False,'CP3_DUAL_UPDATE_AND_GRAPH_UNCHANGED')
        else:ck(r['prepared_reconstructed'] is True,'PREPARE_REQUIRED')
    return stage
