#!/usr/bin/env python3
"""R060C: matched-class repair, two independent initial families in one registry.

Uses preserved R059 field representation and predicates, real services and
R052A checkpoint inspection. R060B adds an explicit finite ceiling language,
a revised information-probe pool and an exactly factored unanimity compiler.
The old runners and their fixed repaired snapshots are NEVER executed.
One persistent authority owns inference -> PENDING -> validation -> routing.
No constructor or repair API takes a learned/winning predicate as input.
"""
from __future__ import annotations
import contextlib
import dataclasses
import hashlib
import http.client
import itertools
import json
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'src'))
import r059_base_preserved as b
import GUARDS_R052A as g
import bqc_unanimous_bridge_r002 as q
import LANGUAGE_R060B as language

RAW = b.RAW_FIELDS
META = ('node_version', 'tenant_id', 'execution_context', 'side_effect_signature')
MODES = ('adaptive_single', 'unanimous')
canon = b.canonical_json
hash_json = b.sha256_json

class Refusal(RuntimeError):
    """A recorded fail-closed decision, not permission to reuse old classes."""


def need(ok: bool, reason: str) -> None:
    if not ok:
        raise Refusal(reason)


def clone(x):
    return json.loads(canon(x))


def hypotheses(rows):
    return language.deserialize(rows)


def filter_hs(hs, request, result):
    return [h for h in hs if q.prediction(h, request) == result]


class WireClient(b.JsonHttpClient):
    """Loopback only, no transparent retries; each HTTP attempt is preserved."""
    def __init__(self, path: Path, limit: int = 1500, *, resume: bool = False):
        super().__init__(b.MetricsLedger())
        self.path = path
        self.wire = []
        self.limit = limit
        if resume:
            need(path.is_file() and not path.is_symlink() and path.stat().st_size < 20_000_000,
                 'UNSAFE_WIRE_RESUME')
            self.wire=[json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line]
            need([r['seq'] for r in self.wire] == list(range(1,len(self.wire)+1)) and
                 len(self.wire)<=limit, 'BROKEN_WIRE_RESUME')
        self.file = path.open('a' if resume else 'x', encoding='utf-8')

    def post(self, url, payload, *, mode, service):
        need(len(self.wire) < self.limit, 'HTTP_BUDGET_EXHAUSTED')
        u = urlsplit(url)
        need(u.scheme == 'http' and u.hostname == '127.0.0.1', 'NON_LOOPBACK_ENDPOINT')
        body = canon(payload).encode('utf-8')
        need(len(body) < 100_000, 'REQUEST_TOO_LARGE')
        seq = len(self.wire) + 1
        row = dict(seq=seq, mode=mode, service=service, endpoint=url,
                   payload=clone(payload), request_bytes=len(body))
        started = time.perf_counter_ns()
        try:
            key = ('127.0.0.1', u.port)
            conn = self._connections.get(key)
            if conn is None:
                conn = http.client.HTTPConnection(key[0], key[1], timeout=5)
                conn.connect()
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self._connections[key] = conn
            conn.request('POST', u.path, body=body,
                         headers={'Content-Type': 'application/json',
                                  'Content-Length': str(len(body)), 'Connection': 'keep-alive'})
            response = conn.getresponse()
            data = response.read(100_001)
            need(len(data) <= 100_000, 'RESPONSE_TOO_LARGE')
            decoded = json.loads(data)
            row.update(status=response.status, response=decoded, response_bytes=len(data))
            need(response.status == 200, 'HTTP_NON_200')
            return decoded
        except BaseException as exc:
            row['error'] = type(exc).__name__ + ': ' + str(exc)
            raise
        finally:
            row['elapsed_ms'] = (time.perf_counter_ns() - started) / 1_000_000
            self.wire.append(row)
            self.file.write(canon(row) + '\n'); self.file.flush()
            self.metrics.record(mode=mode, service=service, path=u.path,
                                request_bytes=len(body), response_bytes=row.get('response_bytes', 0),
                                elapsed_ms=row['elapsed_ms'], status=row.get('status', 0))

    def close(self):
        super().close()
        if not self.file.closed:
            self.file.close()


class Store(b.StateStore):
    def __init__(self, path):
        super().__init__(path)
        self.conn.isolation_level = None
        self.conn.execute('PRAGMA synchronous=FULL')
        self.conn.executescript('''
          CREATE TABLE IF NOT EXISTS p1_branches(id TEXT PRIMARY KEY, data_json TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS p1_classes(id TEXT PRIMARY KEY, data_json TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS p1_executions(id TEXT PRIMARY KEY, data_json TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS p1_cycles(id TEXT PRIMARY KEY, data_json TEXT NOT NULL);
        ''')

    @contextlib.contextmanager
    def tx(self):
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.conn.execute('COMMIT')
        except BaseException:
            self.conn.execute('ROLLBACK')
            raise

    def emit(self, kind, payload, claim='R058A'):
        cur = self.conn.execute('INSERT INTO events(claim_step,event_type,payload_json,created_ns) '
                                'VALUES(?,?,?,?)', (claim, kind, canon(payload), time.time_ns()))
        return cur.lastrowid

    def put(self, table, ident, obj, new=False):
        need(table in ('branches', 'classes', 'executions', 'cycles'), 'BAD_TABLE')
        sql = 'INSERT INTO p1_' + table + ' VALUES(?,?)'
        if not new:
            sql += ' ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json'
        self.conn.execute(sql, (ident, canon(obj)))

    def get(self, table, ident):
        need(table in ('branches', 'classes', 'executions', 'cycles'), 'BAD_TABLE')
        r = self.conn.execute('SELECT data_json FROM p1_' + table + ' WHERE id=?', (ident,)).fetchone()
        need(r is not None, 'MISSING_' + table.upper() + ':' + ident)
        return json.loads(r[0])

    def all(self, table):
        need(table in ('branches', 'classes', 'executions', 'cycles'), 'BAD_TABLE')
        return [json.loads(r[0]) for r in self.conn.execute('SELECT data_json FROM p1_' + table + ' ORDER BY id')]

    def snapshot(self):
        return {c['class_id']: {'class': c, 'hash': hash_json(c)} for c in self.all('classes')}


class Adapter(b.Workflow):
    """Adapter for the original copy-only normalize/context/prepare process.

    Earlier checkpoints replay the genuinely missing services. Late checkpoints
    require agreement of both raw representations. No arbitrary derived-field
    updater is claimed for a different process.
    """
    def execute_origin_from_prepared(self, prepared, *, mode):
        req = prepared['request']
        payload = prepared.get('opaque_payload')
        need(isinstance(payload, dict), 'NO_PREPARED_PAYLOAD')
        need(all(type(payload.get(f)) is type(req.get(f)) and payload.get(f) == req.get(f)
                 for f in RAW), 'DUAL_REPRESENTATION_MISMATCH')
        for f in ('node_version', 'tenant_id', 'execution_context'):
            need(prepared.get(f) == req.get(f), 'PREPARED_CONTEXT_MISMATCH:' + f)
        response = self.client.post(self.endpoints.origin,
                    {'request': dict(req), 'opaque_payload': dict(payload),
                     'side_effect_signature': prepared['side_effect_signature']},
                    mode=mode, service='opaque_origin')
        need(response.get('node_version') == prepared['node_version'] and
             response.get('side_effect_signature') == prepared['side_effect_signature'],
             'REFERENCE_CONTEXT_MISMATCH')
        need(response.get('result') in ('ALLOW', 'DENY'), 'RESULT_OUTSIDE_CONFIGURED_DOMAIN')
        return response['result']

    def check(self, cp, branch, source, fields):
        env = branch['envelope']
        try:
            reasons = g.inspect_checkpoint(cp, source_id=source['request']['request_id'],
                      changed=set(fields), version=env['node_version'],
                      tenant=env['tenant_id'], context=env['execution_context'])
        except (KeyError, TypeError, ValueError):
            return ['MALFORMED_CHECKPOINT']
        if cp['state']['request'] != source['prepared']['request']:
            reasons.append('SOURCE_REQUEST_CHANGED')
        if cp['stage_index'] >= 3 and cp['state'].get('side_effect_signature') != env['side_effect_signature']:
            reasons.append('SIDE_EFFECT_PROFILE_CHANGED')
        # Fixed declared adapter schemas. Undeclared derived data are not silently carried forward.
        allowed = {1: {'request','stage','schema','side_effect_free'},
                   2: {'request','stage','context_token','side_effect_free'},
                   3: {'request','stage','opaque_payload','node_version','tenant_id',
                       'execution_context','side_effect_signature','exposed_runtime_dependencies',
                       'exposed_relation_dependencies','mutable_raw_coordinates','side_effect_free'}}
        if set(cp['state']) - allowed.get(cp['stage_index'], set()):
            reasons.append('UNDECLARED_STATE_FIELDS')
        if len(cp['trace']) != cp['stage_index'] or [t.get('stage_index') for t in cp['trace']] != list(range(1, cp['stage_index']+1)):
            reasons.append('TRACE_ORDER_OR_PREFIX')
        return sorted(set(reasons))

    def select(self, branch, source, fields):
        candidates, chosen = [], None
        for cp in sorted(self.store.checkpoints_for_request(source['request']['request_id']),
                         key=lambda x: x['stage_index'], reverse=True):
            reasons = self.check(cp, branch, source, fields)
            candidates.append({'checkpoint_id': cp['checkpoint_id'], 'stage': cp['stage_index'],
                               'reasons': reasons, 'safe': cp['safe'], 'state_hash': hash_json(cp['state'])})
            if not reasons and chosen is None:
                chosen = cp
        self.store.emit('CHECKPOINT_SELECTION', {'branch': branch['id'], 'source': source['id'],
                         'required_fields': sorted(fields), 'candidates': candidates,
                         'selected': chosen['checkpoint_id'] if chosen else None}, '1e,2,3')
        need(chosen is not None, 'NO_LEGAL_E1_CHECKPOINT')
        return chosen

    def probe(self, cp_id, branch, source, replacements, *, mode):
        cp = self.store.get_checkpoint(cp_id)
        need(not self.check(cp, branch, source, replacements), 'CHECKPOINT_CHANGED_BEFORE_RESTORE')
        need(set(replacements).issubset(RAW), 'UNDECLARED_SUBSTITUTION')
        st, _ = b.restore_and_substitute(store=self.store, checkpoint_id=cp_id, replacements=replacements)
        req = st['request']
        for f in RAW:
            need(type(req[f]) is (bool if f == 'vip' else int), 'BAD_RAW_TYPE')
            expected = replacements.get(f, source['prepared']['request'][f])
            need(req[f] == expected, 'UNSELECTED_COORDINATE_CHANGED')
        start = len(self.client.wire)
        if cp['stage_index'] == 1:
            st = self.client.post(self.endpoints.context, {'request': st['request']}, mode=mode, service='context')
        if cp['stage_index'] <= 2:
            st = self.client.post(self.endpoints.prepare, {'request': st['request']}, mode=mode, service='prepare')
        restored = clone(st)
        result = self.execute_origin_from_prepared(st, mode=mode)
        return restored, result, list(range(start + 1, len(self.client.wire) + 1))


class Controller:
    def __init__(self, store: Store, adapter: Adapter, protocol: dict):
        self.store, self.adapter, self.protocol = store, adapter, protocol
        self.client = adapter.client
        self.max_cycles = protocol['limits']['cycles']

    @staticmethod
    def envelope(tenant):
        return b.SupportEnvelope(node_version=b.NODE_VERSION, tenant_id=tenant,
               execution_context=b.EXECUTION_CONTEXT, side_effect_signature=b.SIDE_EFFECT_SIGNATURE,
               numeric_ranges={'balance': (0,200), 'credit': (0,100), 'amount': (0,200)}).to_json()

    @staticmethod
    def supports(envelope, prepared):
        try:
            env = b.SupportEnvelope(**envelope)
            ok, why = env.contains(prepared)
            req = prepared['request']
            for f in ('node_version','tenant_id','execution_context'):
                if req.get(f) != prepared.get(f):
                    ok = False; why.append('nested:' + f)
            return ok, why
        except (ValueError, KeyError, TypeError):
            return False, ['invalid_supported_state']

    def completed(self, request, mode):
        need(not self.store.conn.execute('SELECT 1 FROM p1_executions WHERE id=?', (request['request_id'],)).fetchone(),
             'DUPLICATE_EXECUTION_ID')
        execution = self.adapter.execute_full(request, mode=mode)
        execution.update(id=request['request_id'], source_kind='REAL_ORIGIN',
                         origin_http_seq=len(self.client.wire))
        self.store.put('executions', execution['id'], execution, new=True)
        self.store.emit('COMPLETED_EXECUTION', execution, '1a')
        return execution

    def bootstrap(self, ident, mode, tenant):
        """Two source classes, two repair families, one authoritative registry.
        These are INITIAL incomplete rules, not a learned or supplied repair.
        The ALLOW family uses unanimity: syntactically different hypotheses can
        be indistinguishable inside this source class.
        """
        need(mode in MODES, 'UNSUPPORTED_MODE')
        allow_id=ident+'/ALLOW_FAMILY'
        for bid in (ident,allow_id):
            need(not self.store.conn.execute('SELECT 1 FROM p1_branches WHERE id=?',(bid,)).fetchone(),
                 'BRANCH_ALREADY_EXISTS')
        e1=self.completed(b.base_request(request_id=ident+'-E1',balance=25,credit=0,amount=70,
                                         vip=False,tenant_id=tenant),ident+'/SOURCE_E1')
        ea=self.completed(b.base_request(request_id=ident+'-EA',balance=70,credit=0,amount=60,
                                         vip=False,tenant_id=tenant),ident+'/SOURCE_ALLOW')
        need(e1['result']=='DENY' and ea['result']=='ALLOW','BOOTSTRAP_OUTPUTS_DIFFER')
        env=self.envelope(tenant);initial_allow=b.relation_spec(1,0,0)
        branches=[]
        with self.store.tx():
            for bid,cid,kind,pred,result,execution,selected_mode,validation_profile in (
                (ident,ident+'/ROOT','DENY',b.not_spec(initial_allow),'DENY',e1,mode,
                 'single' if mode=='adaptive_single' else 'unanimous'),
                (allow_id,ident+'/UNAFFECTED','ALLOW',initial_allow,'ALLOW',ea,'unanimous','allow_unanimous')):
                branch=dict(id=bid,root=cid,mode=selected_mode,envelope=env,revision=0,state='INITIAL',
                            hypotheses=[],observations=[],pair=None,source_e1=execution['id'],
                            source_results={result:execution['id']},current_cycle=None,
                            initial_result=result,source_class_kind=kind,validation_profile=validation_profile)
                row=dict(class_id=cid,branch=bid,parent_id=None,predicate=pred,stored_result=result,
                         support=env,status='ACTIVE',revision=1,generation=0,source_execution_id=execution['id'])
                need(b.eval_relation(pred,execution['prepared']['request']),'INITIAL_SOURCE_OUTSIDE_CLASS')
                self.store.put('branches',bid,branch,new=True)
                self.store.put('classes',cid,row,new=True)
                branches.append(branch)
            self.store.emit('BOOTSTRAPPED',{'branch':branches[0],'allow_branch':branches[1],
                             'snapshot':self.store.snapshot()},'1a,13,14,R060C')
        return branches[0]

    def route(self, prepared):
        with self.store.tx():
            eligible=[]
            for c in self.store.all('classes'):
                ok,_ = self.supports(c['support'], prepared)
                if ok and c['status']=='ACTIVE' and b.eval_relation(c['predicate'],prepared['request']):
                    eligible.append(c)
            if len(eligible) == 1:
                c=eligible[0]
                answer=dict(route='REUSE', class_id=c['class_id'], branch=c['branch'],
                            class_revision=c['revision'], generation=c['generation'],
                            source_execution_id=c['source_execution_id'], result=c['stored_result'],
                            predicate=clone(c['predicate']), support=clone(c['support']))
            else:
                answer=dict(route='ORIGIN', result=None, reason='NO_UNIQUE_SUPPORTED_ACTIVE_CLASS',
                            match_count=len(eligible), matches=[x['class_id'] for x in eligible])
            self.store.emit('ROUTE_DECIDED', {'request':prepared['request'], 'decision':answer}, '1i,10')
            return answer

    def handle(self, request, *, audit=None, learn=True):
        need(isinstance(request.get('request_id'),str), 'REQUEST_ID_REQUIRED')
        need(all(type(request.get(f)) is (bool if f=='vip' else int) for f in RAW), 'INPUT_SCHEMA_NOT_SUPPORTED')
        ident=request['request_id']
        need(not self.store.conn.execute('SELECT 1 FROM p1_executions WHERE id=?',(ident,)).fetchone(),
             'DUPLICATE_EXECUTION_ID')
        prepared, trace, cps = self.adapter.execute_to_pre_origin(request, mode=ident+'/PREPARE')
        route=self.route(prepared)
        begin=len(self.client.wire)
        result=route['result'] if route['route']=='REUSE' else self.adapter.execute_origin_from_prepared(prepared,mode=ident+'/PRIMARY_ORIGIN')
        execution=dict(id=ident, request=clone(request), prepared=prepared, trace=trace,
                       checkpoint_ids=cps, result=result, route=route, bypassed=route['route']=='REUSE',
                       source_kind='REUSED' if route['route']=='REUSE' else 'REAL_ORIGIN',
                       origin_http_seq=None if route['route']=='REUSE' else len(self.client.wire),
                       primary_origin_calls=len(self.client.wire)-begin)
        if execution['source_kind']=='REAL_ORIGIN':
            execution['trace']=trace+[{'stage_index':4,'stage_name':'opaque_origin','network_service_invocation':True}]
        self.store.put('executions',ident,execution,new=True)
        self.store.emit('PRIMARY_RESPONSE',execution,'1b,1i')
        response=dict(execution_id=ident, primary_result=result, bypassed=execution['bypassed'],
                      route=route, audit_result=None, mismatch=False, repair=None)
        if audit is None:
            audit=b.deterministic_audit(ident, self.protocol['sampled_audit_percent'])
        if execution['bypassed'] and audit:
            try:
                truth=self.adapter.execute_origin_from_prepared(prepared,mode=ident+'/SHADOW_AUDIT')
            except Refusal as exc:
                # R058B: the rejected reference belongs to the actually used class.
                # Root/descendant refusals quarantine their shared learned family;
                # a separate initial class must NOT quarantine the unrelated root.
                branch = self.store.get('branches', route['branch'])
                affected = self.store.get('classes', route['class_id'])
                if (affected['class_id'] == branch['root'] or
                        affected['parent_id'] == branch['root']):
                    quarantine_scope = 'REPAIR_FAMILY'
                    self.disable(branch['id'], 'OFF_REFERENCE_CONTEXT', str(exc))
                else:
                    quarantine_scope = 'MATCHED_CLASS_ONLY'
                    with self.store.tx():
                        current = self.store.get('classes', affected['class_id'])
                        need(current == affected, 'CLASS_CHANGED_DURING_REFERENCE_REFUSAL')
                        before = self.store.snapshot()
                        affected['status'] = 'QUARANTINED_REFERENCE_CONTEXT'
                        affected['revision'] += 1
                        self.store.put('classes', affected['class_id'], affected)
                        self.store.emit('REFERENCE_CONTEXT_CLASS_DISABLED', {
                            'execution_id': ident, 'class_id': affected['class_id'],
                            'reason': str(exc), 'before': before,
                            'after': self.store.snapshot()}, 'R058B_REFERENCE_SAFETY')
                response['repair'] = {'status': 'OFF_REFERENCE_CONTEXT',
                                      'class_id': affected['class_id'],
                                      'quarantine_scope': quarantine_scope}
                self.store.emit('AUDIT_REFUSED', {
                    'execution_id': ident, 'reason': str(exc),
                    'class_id': affected['class_id'],
                    'quarantine_scope': quarantine_scope}, '3,7')
                return response
            reference=clone(execution)
            reference.update(id=ident+'::reference',result=truth,source_kind='REAL_ORIGIN',
                             origin_http_seq=len(self.client.wire), trace=trace+[{'stage_index':4,'stage_name':'opaque_origin','network_service_invocation':True}])
            self.store.put('executions',reference['id'],reference,new=True)
            response.update(audit_result=truth,mismatch=truth!=result)
            self.store.emit('AUDIT_REFERENCE',{'execution_id':ident,'reference_id':reference['id'],
                        'http_seq':reference['origin_http_seq'],'primary_result':result,'truth':truth,
                        'mismatch':truth!=result,'decision':route},'1c,7')
            if truth!=result:
                branch=self.store.get('branches',route['branch'])
                affected=self.store.get('classes',route['class_id'])
                if affected['class_id'] != branch['root'] and affected['parent_id'] != branch['root']:
                    # Fail closed for an unregistered class outside its declared repair family.
                    # R060C bootstrap registers both initial source classes as roots.
                    with self.store.tx():
                        affected['status']='QUARANTINED_UNSUPPORTED_REPAIR';affected['revision']+=1
                        self.store.put('classes',affected['class_id'],affected)
                        self.store.emit('UNSUPPORTED_CLASS_DISABLED',{'class':affected,'reference':reference['id']},'7')
                    response['repair']={'status':'OFF_UNSUPPORTED_REPAIR','class_id':affected['class_id']}
                    return response
                self.disable(branch['id'],'QUARANTINED','AUDIT_MISMATCH')
                if branch['pair'] is None:
                    response['repair']=self.diagnose(branch['id'],execution,reference)
                else:
                    response['repair']=self.update_family(branch['id'],reference,'AUDIT_MISMATCH')
        elif not execution['bypassed'] and learn:
            # Only evidence for a supported existing H and its own G1 may narrow it.
            for branch in self.store.all('branches'):
                ok,_=self.supports(branch['envelope'],prepared)
                root=self.store.get('classes',branch['root'])
                if ok and branch['state']=='ACTIVE' and branch['hypotheses'] and b.eval_relation(root['predicate'],request):
                    response['repair']=self.update_family(branch['id'],execution,'DISAGREEMENT_ORIGIN')
                    break
        return response

    def disable(self, ident, state, reason):
        with self.store.tx():
            branch=self.store.get('branches',ident)
            for c in self.store.all('classes'):
                if c['branch']==ident and (c['class_id']==branch['root'] or c['parent_id']==branch['root']):
                    if c['status']=='ACTIVE':
                        c['status']='QUARANTINED'; c['revision']+=1
                        self.store.put('classes',c['class_id'],c)
            branch['state']=state
            self.store.put('branches',ident,branch)
            self.store.emit('BRANCH_DISABLED',{'branch':ident,'state':state,'reason':reason,
                                             'snapshot':self.store.snapshot()},'5,7,12')

    def diagnose(self, ident, e2, reference):
        branch=self.store.get('branches',ident)
        source=self.store.get('executions',e2['route']['source_execution_id'])
        root=self.store.get('classes',branch['root'])
        try:
            need(source['source_kind']=='REAL_ORIGIN' and source['result']==e2['result'], 'INVALID_CACHE_SOURCE')
            need(source['checkpoint_ids'], 'NO_SOURCE_STATES')
            for f in META:
                need(source['prepared'].get(f)==e2['prepared'].get(f)==reference['prepared'].get(f), 'PAIR_CONTEXT_MISMATCH')
            need(self.supports(branch['envelope'],source['prepared'])[0] and self.supports(branch['envelope'],e2['prepared'])[0], 'PAIR_OUT_OF_SCOPE')
            need(b.eval_relation(root['predicate'],source['prepared']['request']) and b.eval_relation(root['predicate'],e2['prepared']['request']), 'PAIR_OUTSIDE_ROOT')
            delta={f:{'first_value':source['prepared']['request'][f], 'second_value':e2['prepared']['request'][f]}
                   for f in RAW if source['prepared']['request'][f]!=e2['prepared']['request'][f]}
            need(delta, 'EMPTY_OBSERVABLE_DELTA')
            need(len(delta)>=2, 'INSUFFICIENT_NONEMPTY_PROPER_SUBSETS')
            pair=dict(first_execution_id=source['id'], second_execution_id=e2['id'],
                      reference_execution_id=reference['id'], first_request=source['prepared']['request'],
                      second_request=e2['prepared']['request'], differences=delta,
                      cached_result=source['result'], reference_result=reference['result'],
                      initial_predicate=e2['route']['predicate'], source_checkpoint_ids=source['checkpoint_ids'])
            pair['id']='PAIR-'+hash_json(pair)[:20]
            branch['pair']=pair
            branch['source_results']={source['result']:source['id'], reference['result']:reference['id']}
            self.store.put('branches',ident,branch)
            self.store.emit('PAIR_COMPUTED',{'branch':ident,'pair':pair},'1d')
            # All four coordinates can be needed by adaptive states, not just Delta.
            cp=self.adapter.select(branch,source,set(RAW))
            branch['selected_checkpoint_id']=cp['checkpoint_id']
            branch['observations']=[{'kind':'SOURCE','request':source['prepared']['request'], 'result':source['result'],'http_seq':source['origin_http_seq']},
                                    {'kind':'REFERENCE','request':e2['prepared']['request'], 'result':reference['result'],'http_seq':reference['origin_http_seq']}]
            hs=language.family()
            for ob in branch['observations']:
                hs=filter_hs(hs,ob['request'],ob['result'])
            self.store.emit('FAMILY_INITIAL_FILTER',{'branch':ident,'family':[dataclasses.asdict(h) for h in language.family()],
                         'remaining':[dataclasses.asdict(h) for h in hs], 'observations':branch['observations']},'1g')
            used={b.probe_key(ob['request']) for ob in branch['observations']}
            order=[f for f in ('vip','credit','balance','amount') if f in delta]
            for n,retained in enumerate(order,1):
                fields=[f for f in RAW if f in delta and f!=retained]
                replacements={f:delta[f]['second_value'] for f in fields}
                ob,hs=self.run_probe(branch,source,cp,replacements,hs,'DELTA_SUBSET',n,
                                     selected=fields)
                branch['observations'].append(ob); used.add(b.probe_key(ob['request']))
            n=len(order)
            if branch['mode']=='adaptive_single':
                pool=[r for r in language.probe_pool(e2['prepared']['request'],self.protocol) if b.eval_relation(root['predicate'],r)]
                while len(hs)>1 and n<self.protocol['limits']['selection_probes']:
                    req=language.choose_information_probe(remaining=hs,pool=pool,used=used,base=e2['prepared']['request'])
                    if req is None: break
                    n+=1
                    ob,hs=self.run_probe(branch,source,cp,{f:req[f] for f in RAW},hs,'ADAPTIVE',n)
                    branch['observations'].append(ob);used.add(b.probe_key(ob['request']))
                need(len(hs)==1, 'NO_UNIQUE_H_WITHIN_BUDGET')
            need(hs, 'EMPTY_H_AFTER_PROBES')
            branch['hypotheses']=[dataclasses.asdict(h) for h in hs]
            self.store.put('branches',ident,branch)
            self.store.emit('INFERRED_FROM_HTTP',{'branch':ident,'mode':branch['mode'],
                       'pair_id':pair['id'],'hypotheses':branch['hypotheses'],
                       'selection_probe_count':n,'relation_not_input_field':True},'1g,4,8,11')
            return self.stage_validate(ident,'INITIAL_DIAGNOSIS')
        except Refusal as exc:
            self.disable(ident,'OFF_DIAGNOSIS',str(exc))
            self.store.emit('DIAGNOSIS_REFUSED',{'branch':ident,'reason':str(exc)},'1d,1e,3,5')
            return {'status':'OFF_DIAGNOSIS','reason':str(exc)}

    def run_probe(self, branch, source, cp, replacements, hs, kind, index, selected=None):
        mode=branch['id']+'/PROBE/'+str(index)+'/'+kind
        prepared,result,wire=self.adapter.probe(cp['checkpoint_id'],branch,source,replacements,mode=mode+'/SUFFIX')
        # Independent physical replay control. Its answer is NOT fed to the learner.
        begin=len(self.client.wire)
        full_pre,_,_=self.adapter.execute_to_pre_origin(dict(prepared['request']),mode=mode+'/FULL_EQUIVALENCE',store_checkpoints=False)
        full_result=self.adapter.execute_origin_from_prepared(full_pre,mode=mode+'/FULL_EQUIVALENCE')
        full_wire=list(range(begin+1,len(self.client.wire)+1))
        need(result==full_result and prepared['request']==full_pre['request'] and prepared['opaque_payload']==full_pre['opaque_payload'], 'SUFFIX_FULL_MISMATCH')
        need(b.eval_relation(self.store.get('classes',branch['root'])['predicate'],prepared['request']), 'PROBE_OUTSIDE_ROOT')
        after=filter_hs(hs,prepared['request'],result)
        row=dict(branch=branch['id'],pair_id=branch['pair']['id'],kind=kind,index=index,
                 checkpoint_id=cp['checkpoint_id'],source_execution_id=source['id'],
                 stage=cp['stage_index'],selected_delta_fields=selected,replacements=replacements,
                 request=prepared['request'],prepared=prepared,result=result,http_seq=wire[-1],
                 suffix_http=wire,full_http=full_wire,full_result=full_result,
                 hypotheses_before=[dataclasses.asdict(h) for h in hs],
                 hypotheses_after=[dataclasses.asdict(h) for h in after])
        self.store.emit('PROBE_HTTP_OBSERVATION',row,'1f,1g,4,9')
        return row,after

    def update_family(self, ident, reference, reason):
        branch=self.store.get('branches',ident)
        root=self.store.get('classes',branch['root'])
        need(reference['source_kind']=='REAL_ORIGIN', 'FAMILY_UPDATE_REQUIRES_HTTP')
        need(self.supports(branch['envelope'],reference['prepared'])[0] and b.eval_relation(root['predicate'],reference['prepared']['request']), 'UPDATE_OUTSIDE_BRANCH')
        old=branch['hypotheses']
        new=[dataclasses.asdict(h) for h in filter_hs(hypotheses(old),reference['prepared']['request'],reference['result'])]
        if new==old:
            return {'status':'UNCHANGED_H'}
        branch['observations'].append({'kind':reason,'request':reference['prepared']['request'],
                     'result':reference['result'],'http_seq':reference['origin_http_seq']})
        branch['hypotheses']=new
        self.store.put('branches',ident,branch)
        self.store.emit('FAMILY_UPDATED_FROM_HTTP',{'branch':ident,'reason':reason,'before':old,'after':new,
                   'request':reference['prepared']['request'],'result':reference['result'],
                   'http_seq':reference['origin_http_seq'],'pair_id':branch['pair']['id']},'7,12')
        return self.stage_validate(ident,reason)

    def stage_validate(self, ident, reason):
        need(len(self.store.all('cycles')) < self.max_cycles,'CYCLE_BUDGET')
        branch=self.store.get('branches',ident)
        hs=hypotheses(branch['hypotheses'])
        # Do not accept a supplied winner: recompute the full surviving family from
        # the actually recorded source/reference/probe responses before staging.
        consistent=language.family()
        need(branch['pair'] is not None and branch['observations'], 'NO_INFERENCE_PROVENANCE')
        for ob in branch['observations']:
            seq=ob['http_seq']
            need(1 <= seq <= len(self.client.wire), 'OBSERVATION_WITHOUT_WIRE_RECORD')
            wire=self.client.wire[seq-1]
            need(wire['service']=='opaque_origin' and wire.get('status')==200 and
                 wire.get('response',{}).get('result')==ob['result'] and
                 all(wire['payload']['request'][f]==ob['request'][f] for f in RAW),
                 'OBSERVATION_WIRE_MISMATCH')
            consistent=filter_hs(consistent,ob['request'],ob['result'])
        need([dataclasses.asdict(h) for h in consistent]==branch['hypotheses'],
             'HYPOTHESES_NOT_DERIVED_FROM_OBSERVATIONS')
        with self.store.tx():
            live=self.store.get('branches',ident)
            need(live['revision']==branch['revision'] and live['hypotheses']==branch['hypotheses'],'STALE_INFERENCE_COMMIT')
            before=self.store.snapshot()
            root=self.store.get('classes',branch['root'])
            for c in self.store.all('classes'):
                if c['class_id']==branch['root'] or c['parent_id']==branch['root']:
                    if c['status'] not in ('RETIRED','RETIRED_REPLACED'):
                        c['status']='RETIRED_REPLACED';c['revision']+=1
                        self.store.put('classes',c['class_id'],c)
            branch['revision']+=1
            gen=branch['revision']
            cycle_id=ident+'/CYCLE/'+str(gen)
            branch['current_cycle']=cycle_id
            children=[]
            for label in ('ALLOW','DENY') if hs else ():
                need(label in branch['source_results'],'NO_REAL_SOURCE_FOR_RESULT')
                source=self.store.get('executions',branch['source_results'][label])
                need(source['source_kind']=='REAL_ORIGIN' and source['result']==label,'UNPROVEN_RESULT_SOURCE')
                pred=language.compile_unanimous(root['predicate'],hs,label)
                c=dict(class_id=ident+'/G'+str(gen)+'/'+label,branch=ident,parent_id=branch['root'],
                       predicate=pred,stored_result=label,support=branch['envelope'],
                       status='PENDING_VALIDATION',revision=1,generation=gen,
                       source_execution_id=source['id'])
                self.store.put('classes',c['class_id'],c,new=True);children.append(c['class_id'])
            branch['state']='PENDING_VALIDATION' if hs else 'OFF_EMPTY_H'
            self.store.put('branches',ident,branch)
            cycle=dict(id=cycle_id,branch=ident,generation=gen,state=branch['state'],
                       hypotheses=branch['hypotheses'],pair_id=branch['pair']['id'],
                       children=children,reason=reason,validation=[],
                       outside_before={k:v['hash'] for k,v in before.items()
                                       if not(k==branch['root'] or v['class']['parent_id']==branch['root'])})
            self.store.put('cycles',cycle_id,cycle,new=True)
            self.store.emit('CANDIDATES_STAGED',{'cycle':cycle,'before':before,'after':self.store.snapshot()},'1h,5,6,11,12')
        if not hs:
            return {'status':'OFF_EMPTY_H','cycle':cycle_id,'remaining':0}
        # Real requests while candidate classes remain PENDING. They cannot bypass.
        req=clone(branch['pair']['second_request']);req['request_id']=ident+'-pending-'+str(gen)
        pending_response=self.handle(req,audit=False,learn=False)
        need(not pending_response['bypassed'],'PENDING_CLASS_WAS_USED')
        self.store.emit('PENDING_REQUEST_FELL_BACK',{'cycle':cycle_id,'response':pending_response},'5')
        return self.validate(ident,cycle_id)

    def validate(self, ident, cycle_id):
        branch=self.store.get('branches',ident)
        cycle=self.store.get('cycles',cycle_id)
        need(branch['current_cycle']==cycle_id and cycle['state']=='PENDING_VALIDATION','STALE_VALIDATION_START')
        children=[self.store.get('classes',k) for k in cycle['children']]
        profile=branch.get('validation_profile', 'single' if branch['mode']=='adaptive_single' else 'unanimous')
        states=self.protocol['validation_states'][profile]
        rows=[];coverage={k:0 for k in cycle['children']}
        for i,coords in enumerate(states,1):
            req=dict(branch['pair']['second_request']);req.update(dict(zip(RAW,coords)))
            req['request_id']=ident+'-validation-'+str(cycle['generation'])+'-'+str(i)
            need(b.probe_key(req) not in {b.probe_key(o['request']) for o in branch['observations']
                                         if o['kind'] not in ('DISAGREEMENT_ORIGIN','AUDIT_MISMATCH')},
                 'VALIDATION_REUSES_SELECTION_STATE')
            p,_,_=self.adapter.execute_to_pre_origin(req,mode=req['request_id'],store_checkpoints=False)
            supported,_=self.supports(branch['envelope'],p)
            matches=[c for c in children if supported and b.eval_relation(c['predicate'],p['request'])]
            predicted=matches[0]['stored_result'] if len(matches)==1 else None
            cid=matches[0]['class_id'] if len(matches)==1 else None
            if cid:coverage[cid]+=1
            truth=self.adapter.execute_origin_from_prepared(p,mode=req['request_id'])
            row=dict(cycle=cycle_id,request=req,prepared=p,child=cid,predicted=predicted,
                     truth=truth,http_seq=len(self.client.wire),supported=supported)
            rows.append(row);self.store.emit('VALIDATION_HTTP',row,'5')
        passed=(len(rows)==len(states) and all(v>=2 for v in coverage.values()) and
                all(r['supported'] and r['predicted']==r['truth'] for r in rows))
        with self.store.tx():
            live=self.store.get('branches',ident);cur=self.store.get('cycles',cycle_id)
            need(live['current_cycle']==cycle_id and live['revision']==cycle['generation'] and
                 live['hypotheses']==cycle['hypotheses'] and cur['state']=='PENDING_VALIDATION','STALE_VALIDATOR')
            for c in children:
                need(self.store.get('classes',c['class_id'])==c,'CANDIDATE_CHANGED_DURING_VALIDATION')
                c['status']='ACTIVE' if passed else 'QUARANTINED_VALIDATION';c['revision']+=1
                self.store.put('classes',c['class_id'],c)
            live['state']='ACTIVE' if passed else 'OFF_VALIDATION'
            cur.update(state=live['state'],validation=rows,coverage=coverage,passed=passed)
            self.store.put('cycles',cycle_id,cur);self.store.put('branches',ident,live)
            after=self.store.snapshot()
            need(all(k in after and after[k]['hash']==v for k,v in cycle['outside_before'].items()),'UNRELATED_CLASS_CHANGED')
            self.store.emit('VALIDATION_COMMITTED',{'cycle':cycle_id,'passed':passed,'coverage':coverage,
                          'after':after,'state':live['state']},'5,6,12')
        return {'status':live['state'],'cycle':cycle_id,'remaining':len(cycle['hypotheses']),
                'validation_http':len(rows),'passed':passed}
