"""R068D research safety guard for finite, unverifiable R068C box generalization.

Require an exact, paid origin witness for any request routed to an R068C-repaired
branch. Unobserved coordinates are sent to REAL origin, even if a broad class
predicate matches. This cannot prove arbitrary future policy changes; it
prevents the two specific blind-generalization failures in R068D under a
single frozen protocol/configuration. No access to oracle internals.
"""
from __future__ import annotations
import json


def install(rt):
    parent=rt.Controller
    c=rt.c

    class GuardController(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.r068d=dict(allowed_evidenced=0,forced_origin=0,unchanged=0)

        def _r068d_allowed(self,route,request):
            if route is None or route.get('route')!='REUSE':return True
            branch=self.store.get('branches',route['branch'])
            if 'r068c_exception_language' not in branch:return True
            # No admissible shortcut on bad state, unvalidated language or a
            # disconnected revision. Fresh SQL on every decision, no proof cache.
            language=branch['r068c_exception_language']
            if branch['state']!='ACTIVE' or language.get('status')!='VALIDATED_FINITE_CORPUS':
                return False
            rows=self.store.conn.execute('SELECT data_json FROM p1_r068c_recoveries').fetchall()
            qualified=[]
            for (raw,) in rows:
                rec=json.loads(raw)
                if rec.get('branch')==route['branch'] and rec.get('status')=='ACTIVE_VALIDATED':
                    qualified.append(rec)
            if len(qualified)!=1:return False
            rec=qualified[0]
            current=self.store.get('classes',route['class_id'])
            if (current['status']!='ACTIVE' or
                current['revision']!=route['class_revision'] or
                current['generation']!=route['generation'] or
                current['stored_result']!=route['result'] or
                route['class_id'] not in rec.get('activated_children',()) or
                rec['hypothesis'].get('bounds')!=language.get('bounds')):
                return False
            coords=tuple(request[k] for k in rt.RAW)
            wire=self.client.wire
            def origin(seq,truth):
                if type(seq) is not int or not (1<=seq<=len(wire)):return False
                entry=wire[seq-1]
                return (entry['seq']==seq and entry['service']=='opaque_origin' and
                        entry.get('status')==200 and entry['response']['result']==truth and
                        tuple(entry['payload']['request'][k] for k in rt.RAW)==coords and
                        entry['payload']['request']['node_version']==request['node_version'] and
                        entry['payload']['request']['execution_context']==request['execution_context'])
            witnesses=[]
            for p in rec['selection']:
                if tuple(p['request'][k] for k in rt.RAW)==coords:
                    # Selection requires BOTH checkpoint replay and independent
                    # full-origin control. An invented DB witness cannot qualify.
                    if (p['probe_http'] and len(p['full_http'])==4 and
                        origin(p['probe_http'][-1],p['result']) and
                        origin(p['full_http'][-1],p['result']) and
                        [wire[i-1]['service'] for i in p['full_http']]==
                        ['normalize','context','prepare','opaque_origin']):
                        witnesses.append(p['result'])
            for v in rec['validation']:
                if tuple(v['request'][k] for k in rt.RAW)==coords and v['truth']==v['predicted']:
                    idx=v['http_seq']
                    if (type(idx) is int and idx>=4 and origin(idx,v['truth']) and
                        [wire[i-1]['service'] for i in range(idx-3,idx+1)]==
                        ['normalize','context','prepare','opaque_origin']):
                        witnesses.append(v['truth'])
            return bool(witnesses) and all(x==route['result'] for x in witnesses)

        def _early_route(self,view):
            route=super()._early_route(view)
            if route is None:return None
            if self._r068d_allowed(route,view['request']):
                self.r068d['allowed_evidenced']+=1
                return route
            self.r068d['forced_origin']+=1
            self.store.emit('R068D_GUARD_DENIED_EARLY_REUSE',dict(
                request_id=view['request']['request_id'],class_id=route['class_id'],
                reason='NO_EXACT_PAID_ORIGIN_WITNESS'), 'R068D')
            return None

        def route(self,prepared):
            route=super().route(prepared)
            if self._r068d_allowed(route,prepared['request']):return route
            # This method is also reached from the ordinary (non-early)
            # controller path, so the policy must apply here too.
            self.store.emit('R068D_GUARD_DENIED_LEGACY_REUSE',dict(
                request_id=prepared['request']['request_id'],class_id=route['class_id'],
                reason='NO_EXACT_PAID_ORIGIN_WITNESS'),'R068D')
            return dict(route='ORIGIN',result=None,reason='R068D_NO_EXACT_PAID_WITNESS',
                        guarded_class_id=route['class_id'])

    rt.Controller=GuardController
    return parent,GuardController
