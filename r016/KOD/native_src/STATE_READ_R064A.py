"""R064A: memoize ONLY branch['state'], conditioned on a fresh SQL row.

Every call SELECTs the same data_json through the same connection as Store.get.
A cached scalar is reusable only after full exact text equality, not a hash,
not a revision counter, and not PRAGMA data_version. No writes/transactions or
full-state accessors are changed. Full JSON histories are still persisted.
"""
from __future__ import annotations
import collections
import json

MAX_ENTRIES = 8
MAX_TEXT_CHARS = 8_000_000

class StateReadMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._state_cache = collections.OrderedDict()
        self._state_chars = 0
        self.state_read_stats = dict(calls=0, sql_reads=0, cache_hits=0,
            json_decodes=0, evictions=0, oversized_or_nonscalar=0,
            max_cached_chars=0, decode_chars=0)
        self.state_max_entries = MAX_ENTRIES
        self.state_max_chars = MAX_TEXT_CHARS

    def branch_state(self, ident):
        stats = self.state_read_stats
        stats['calls'] += 1
        # An actual SELECT also preserves the old behaviour for closed DBs,
        # missing/deleted rows and a transaction's current visible snapshot.
        row = self.conn.execute(
            'SELECT data_json FROM p1_branches WHERE id=?', (ident,)).fetchone()
        stats['sql_reads'] += 1
        self._state_need(row is not None, 'MISSING_BRANCHES:' + ident)
        raw = row[0]
        cached = self._state_cache.get(ident)
        if cached is not None and raw == cached[0]:
            stats['cache_hits'] += 1
            self._state_cache.move_to_end(ident)
            return cached[1]
        # Same decoder and key lookup as the old full get. Errors propagate.
        stats['json_decodes'] += 1
        stats['decode_chars'] += len(raw)
        value = json.loads(raw)['state']
        if cached is not None:
            self._state_chars -= len(cached[0])
            del self._state_cache[ident]
        # Only immutable strings are cached. Unsupported state types follow
        # the old fresh-decode semantics (no caller-mutable cache alias).
        if (type(value) is not str or type(raw) is not str or
                len(raw) > self.state_max_chars or self.state_max_entries < 1):
            stats['oversized_or_nonscalar'] += 1
            return value
        while self._state_cache and (
                len(self._state_cache) >= self.state_max_entries or
                self._state_chars + len(raw) > self.state_max_chars):
            _, prior = self._state_cache.popitem(last=False)
            self._state_chars -= len(prior[0])
            stats['evictions'] += 1
        self._state_cache[ident] = (raw, value)
        self._state_chars += len(raw)
        stats['max_cached_chars'] = max(stats['max_cached_chars'], self._state_chars)
        return value


def make_store(original, need):
    class StateReadStore(StateReadMixin, original):
        _state_need = staticmethod(need)
        last_instance = None
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            StateReadStore.last_instance = self
    # None of these functions may be overridden by this optimisation.
    names = ('get','all','put','tx','emit','snapshot','add_checkpoint',
             'get_checkpoint','checkpoints_for_request','close')
    if not all(getattr(StateReadStore, n) is getattr(original, n) for n in names):
        raise RuntimeError('STORE_CORE_OVERRIDE')
    return StateReadStore


def install(rt):
    if issubclass(rt.c.Store, StateReadMixin):
        raise RuntimeError('OPTIMISER_ALREADY_INSTALLED')
    original = rt.c.Store
    opt = make_store(original, rt.c.need)
    rt.c.Store = opt
    return original, opt
