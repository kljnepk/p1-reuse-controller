#!/usr/bin/env python3
"""R059_UPRP_BRIDGE_R001 — explicit execution-pair provenance for R059.

Derived on 2026-09-15. Original R059 is preserved separately. This variant
computes E1/E2 differences and applies their subsets to E1 checkpoints; it
does not change the hypothesis family or claim patentability.

Confidential research demonstrator.  It is not a patent filing, legal opinion,
production safety proof, or novelty/inventive-step proof.

Runtime architecture
--------------------
Four actual localhost HTTP services form a distributed workflow:
  normalize -> context -> prepare -> opaque origin

The BQC controller sees only the HTTP input/output of the opaque origin.  The
origin's internal policy is not exposed through runtime dependency metadata.
SQLite stores traces, checkpoints, class predicates and the event ledger.

Python 3.10+, standard library only.
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import dataclasses
import hashlib
import http.client
import json
import math
import os
import random
import sqlite3
import socket
import statistics
import threading
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence
from urllib.parse import urlparse

SEED = 59059
NODE_VERSION = "policy-v1"
SIDE_EFFECT_SIGNATURE = "pure-decision-v1"
TENANT = "tenant-A"
EXECUTION_CONTEXT = "checkout"
RAW_FIELDS = ("balance", "credit", "amount", "vip")


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def now_ns() -> int:
    return time.time_ns()


def percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    if len(xs) == 1:
        return xs[0]
    pos = (len(xs) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return xs[lo]
    return xs[lo] * (hi - pos) + xs[hi] * (pos - lo)


# ---------------------------------------------------------------------------
# Runtime metrics for real loopback HTTP calls
# ---------------------------------------------------------------------------

@dataclass
class HttpMetric:
    seq: int
    mode: str
    service: str
    path: str
    request_bytes: int
    response_bytes: int
    elapsed_ms: float
    status: int


class MetricsLedger:
    def __init__(self) -> None:
        self._rows: list[HttpMetric] = []
        self._lock = threading.Lock()
        self._seq = 0

    def record(
        self,
        *,
        mode: str,
        service: str,
        path: str,
        request_bytes: int,
        response_bytes: int,
        elapsed_ms: float,
        status: int,
    ) -> None:
        with self._lock:
            self._seq += 1
            self._rows.append(
                HttpMetric(
                    seq=self._seq,
                    mode=mode,
                    service=service,
                    path=path,
                    request_bytes=request_bytes,
                    response_bytes=response_bytes,
                    elapsed_ms=elapsed_ms,
                    status=status,
                )
            )

    @property
    def rows(self) -> list[HttpMetric]:
        return list(self._rows)

    def snapshot_count(self, *, mode: str | None = None, service: str | None = None) -> int:
        return sum(
            1
            for row in self._rows
            if (mode is None or row.mode == mode)
            and (service is None or row.service == service)
        )

    def aggregate(self) -> list[dict[str, Any]]:
        buckets: dict[tuple[str, str], list[HttpMetric]] = defaultdict(list)
        for row in self._rows:
            buckets[(row.mode, row.service)].append(row)
        out: list[dict[str, Any]] = []
        for (mode, service), rows in sorted(buckets.items()):
            times = [r.elapsed_ms for r in rows]
            out.append(
                {
                    "mode": mode,
                    "service": service,
                    "calls": len(rows),
                    "request_bytes": sum(r.request_bytes for r in rows),
                    "response_bytes": sum(r.response_bytes for r in rows),
                    "wall_ms_sum": sum(times),
                    "mean_ms": statistics.fmean(times) if times else 0.0,
                    "median_ms": statistics.median(times) if times else 0.0,
                    "p95_ms": percentile(times, 0.95),
                }
            )
        return out


# ---------------------------------------------------------------------------
# Real HTTP microservices
# ---------------------------------------------------------------------------

ServiceFn = Callable[[dict[str, Any]], dict[str, Any]]


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(service_name: str, fn: ServiceFn) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                payload = json.loads(raw.decode("utf-8"))
                response = fn(payload)
                body = canonical_json(response).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Service", service_name)
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:  # pragma: no cover - defensive path
                body = canonical_json({"error": type(exc).__name__, "message": str(exc)}).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler


@dataclass
class RunningService:
    name: str
    server: QuietThreadingHTTPServer
    thread: threading.Thread

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/{self.name}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def start_service(name: str, fn: ServiceFn) -> RunningService:
    server = QuietThreadingHTTPServer(("127.0.0.1", 0), make_handler(name, fn))
    thread = threading.Thread(target=server.serve_forever, name=f"r059-{name}", daemon=True)
    thread.start()
    return RunningService(name=name, server=server, thread=thread)


def service_normalize(payload: dict[str, Any]) -> dict[str, Any]:
    req = dict(payload["request"])
    req["balance"] = int(req["balance"])
    req["credit"] = int(req["credit"])
    req["amount"] = int(req["amount"])
    req["vip"] = bool(req["vip"])
    req["tenant_id"] = str(req["tenant_id"])
    req["execution_context"] = str(req["execution_context"])
    req["node_version"] = str(req["node_version"])
    return {
        "request": req,
        "stage": "normalize",
        "schema": "request-v1",
        "side_effect_free": True,
    }


def service_context(payload: dict[str, Any]) -> dict[str, Any]:
    req = dict(payload["request"])
    return {
        "request": req,
        "stage": "context",
        "context_token": f"{req['tenant_id']}::{req['execution_context']}",
        "side_effect_free": True,
    }


def service_prepare(payload: dict[str, Any]) -> dict[str, Any]:
    req = dict(payload["request"])
    # Runtime metadata is deliberately field-level and incomplete with respect
    # to the opaque node's hidden relation.  No derived boolean such as
    # "funds_sufficient" is emitted.
    return {
        "request": req,
        "stage": "prepare",
        "opaque_payload": {key: req[key] for key in RAW_FIELDS},
        "node_version": req["node_version"],
        "tenant_id": req["tenant_id"],
        "execution_context": req["execution_context"],
        "side_effect_signature": SIDE_EFFECT_SIGNATURE,
        "exposed_runtime_dependencies": ["balance", "amount"],
        "exposed_relation_dependencies": [],
        "mutable_raw_coordinates": list(RAW_FIELDS),
        "side_effect_free": True,
    }


def opaque_policy_reference(req: Mapping[str, Any]) -> str:
    """Evaluation reference hidden behind HTTP at runtime.

    The BQC controller never calls this function during learning or routing.
    It is used only by the origin service and the final offline evaluator.
    """
    balance = int(req["balance"])
    credit = int(req["credit"])
    amount = int(req["amount"])
    vip = bool(req["vip"])
    available = balance + credit if vip else balance
    return "ALLOW" if available >= amount else "DENY"


def service_opaque_origin(payload: dict[str, Any]) -> dict[str, Any]:
    req = dict(payload["request"])
    return {
        "result": opaque_policy_reference(req),
        "node_version": req["node_version"],
        "side_effect_signature": SIDE_EFFECT_SIGNATURE,
        "structured_output_version": "decision-v1",
        # No internal dependency set or rule is returned.
    }


class JsonHttpClient:
    def __init__(self, metrics: MetricsLedger) -> None:
        self.metrics = metrics
        self._connections: dict[tuple[str, int], http.client.HTTPConnection] = {}

    def close(self) -> None:
        for conn in self._connections.values():
            with contextlib.suppress(Exception):
                conn.close()
        self._connections.clear()

    def _connection(self, host: str, port: int) -> http.client.HTTPConnection:
        key = (host, port)
        conn = self._connections.get(key)
        if conn is None:
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.connect()
            if conn.sock is not None:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._connections[key] = conn
        return conn

    def post(self, url: str, payload: dict[str, Any], *, mode: str, service: str) -> dict[str, Any]:
        parsed = urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        body = canonical_json(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "keep-alive",
            "X-R059-Mode": mode,
        }
        started = time.perf_counter_ns()
        try:
            conn = self._connection(host, port)
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
        except Exception:
            key = (host, port)
            with contextlib.suppress(Exception):
                self._connections[key].close()
            self._connections.pop(key, None)
            conn = self._connection(host, port)
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        self.metrics.record(
            mode=mode,
            service=service,
            path=path,
            request_bytes=len(body),
            response_bytes=len(raw),
            elapsed_ms=elapsed_ms,
            status=response.status,
        )
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status} from {service}: {raw.decode('utf-8', errors='replace')}")
        return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# SQLite state, checkpoint and evidence ledger
# ---------------------------------------------------------------------------

class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                stage_index INTEGER NOT NULL,
                stage_name TEXT NOT NULL,
                state_json TEXT NOT NULL,
                trace_json TEXT NOT NULL,
                safe INTEGER NOT NULL,
                created_ns INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS checkpoints_request_idx
                ON checkpoints(request_id, stage_index);

            CREATE TABLE IF NOT EXISTS classes (
                class_id TEXT PRIMARY KEY,
                parent_id TEXT,
                predicate_json TEXT NOT NULL,
                stored_result TEXT NOT NULL,
                support_json TEXT NOT NULL,
                status TEXT NOT NULL,
                revision INTEGER NOT NULL,
                created_ns INTEGER NOT NULL,
                updated_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                claim_step TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_ns INTEGER NOT NULL
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()

    def add_checkpoint(
        self,
        *,
        request_id: str,
        stage_index: int,
        stage_name: str,
        state: dict[str, Any],
        trace: list[dict[str, Any]],
        safe: bool,
    ) -> str:
        checkpoint_id = f"cp-{request_id}-{stage_index}-{uuid.uuid4().hex[:8]}"
        self.conn.execute(
            "INSERT INTO checkpoints VALUES (?,?,?,?,?,?,?,?)",
            (
                checkpoint_id,
                request_id,
                stage_index,
                stage_name,
                canonical_json(state),
                canonical_json(trace),
                int(safe),
                now_ns(),
            ),
        )
        self.conn.commit()
        return checkpoint_id

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT * FROM checkpoints WHERE checkpoint_id=?", (checkpoint_id,)
        ).fetchone()
        if row is None:
            raise KeyError(checkpoint_id)
        return {
            "checkpoint_id": row["checkpoint_id"],
            "request_id": row["request_id"],
            "stage_index": row["stage_index"],
            "stage_name": row["stage_name"],
            "state": json.loads(row["state_json"]),
            "trace": json.loads(row["trace_json"]),
            "safe": bool(row["safe"]),
        }

    def checkpoints_for_request(self, request_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT checkpoint_id FROM checkpoints WHERE request_id=? ORDER BY stage_index",
            (request_id,),
        ).fetchall()
        return [self.get_checkpoint(row["checkpoint_id"]) for row in rows]

    def upsert_class(self, item: "LocalClass") -> None:
        ts = now_ns()
        self.conn.execute(
            """
            INSERT INTO classes(class_id,parent_id,predicate_json,stored_result,support_json,status,revision,created_ns,updated_ns)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(class_id) DO UPDATE SET
              parent_id=excluded.parent_id,
              predicate_json=excluded.predicate_json,
              stored_result=excluded.stored_result,
              support_json=excluded.support_json,
              status=excluded.status,
              revision=excluded.revision,
              updated_ns=excluded.updated_ns
            """,
            (
                item.class_id,
                item.parent_id,
                canonical_json(item.predicate),
                item.stored_result,
                canonical_json(item.support),
                item.status,
                item.revision,
                ts,
                ts,
            ),
        )
        self.conn.commit()

    def get_classes(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM classes ORDER BY class_id").fetchall()
        return [
            {
                "class_id": row["class_id"],
                "parent_id": row["parent_id"],
                "predicate": json.loads(row["predicate_json"]),
                "stored_result": row["stored_result"],
                "support": json.loads(row["support_json"]),
                "status": row["status"],
                "revision": row["revision"],
            }
            for row in rows
        ]

    def log_event(self, claim_step: str, event_type: str, payload: dict[str, Any]) -> int:
        cur = self.conn.execute(
            "INSERT INTO events(claim_step,event_type,payload_json,created_ns) VALUES(?,?,?,?)",
            (claim_step, event_type, canonical_json(payload), now_ns()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def export_events(self, path: Path) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM events ORDER BY seq").fetchall()
        out: list[dict[str, Any]] = []
        with path.open("w", encoding="utf-8") as f:
            for row in rows:
                item = {
                    "seq": row["seq"],
                    "claim_step": row["claim_step"],
                    "event_type": row["event_type"],
                    "payload": json.loads(row["payload_json"]),
                    "created_ns": row["created_ns"],
                }
                out.append(item)
                f.write(canonical_json(item) + "\n")
        return out


# ---------------------------------------------------------------------------
# Executable predicates, support envelope and local class registry
# ---------------------------------------------------------------------------


def eval_relation(spec: Mapping[str, Any], req: Mapping[str, Any]) -> bool:
    kind = spec["kind"]
    if kind == "linear_ge_amount":
        lhs = (
            int(spec["balance_coef"]) * int(req["balance"])
            + int(spec["credit_coef"]) * int(req["credit"])
            + int(spec["offset"])
        )
        return lhs >= int(req["amount"])
    if kind == "field_eq":
        return req[spec["field"]] == spec["value"]
    if kind == "not":
        return not eval_relation(spec["arg"], req)
    if kind == "and":
        return all(eval_relation(arg, req) for arg in spec["args"])
    if kind == "or":
        return any(eval_relation(arg, req) for arg in spec["args"])
    raise ValueError(f"Unknown predicate kind: {kind}")


def relation_spec(a: int, b: int, offset: int = 0) -> dict[str, Any]:
    return {
        "kind": "linear_ge_amount",
        "balance_coef": a,
        "credit_coef": b,
        "offset": offset,
        "raw_coordinates": [name for name, coef in (("balance", a), ("credit", b)) if coef] + ["amount"],
    }


def not_spec(arg: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "not", "arg": arg}


def and_spec(*args: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "and", "args": list(args)}


def field_eq_spec(field: str, value: Any) -> dict[str, Any]:
    return {"kind": "field_eq", "field": field, "value": value}


@dataclass
class SupportEnvelope:
    node_version: str
    tenant_id: str
    execution_context: str
    side_effect_signature: str
    numeric_ranges: dict[str, tuple[int, int]]
    vip_domain: tuple[bool, bool] = (False, True)

    def contains(self, state: Mapping[str, Any]) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        if state.get("node_version") != self.node_version:
            reasons.append("node_version")
        if state.get("tenant_id") != self.tenant_id:
            reasons.append("tenant_id")
        if state.get("execution_context") != self.execution_context:
            reasons.append("execution_context")
        if state.get("side_effect_signature") != self.side_effect_signature:
            reasons.append("side_effect_signature")
        req = state["request"] if "request" in state else state
        for field, (lo, hi) in self.numeric_ranges.items():
            value = int(req[field])
            if not (lo <= value <= hi):
                reasons.append(f"range:{field}")
        if bool(req["vip"]) not in self.vip_domain:
            reasons.append("vip_domain")
        return not reasons, reasons

    def to_json(self) -> dict[str, Any]:
        return {
            "node_version": self.node_version,
            "tenant_id": self.tenant_id,
            "execution_context": self.execution_context,
            "side_effect_signature": self.side_effect_signature,
            "numeric_ranges": {key: list(value) for key, value in self.numeric_ranges.items()},
            "vip_domain": list(self.vip_domain),
        }


@dataclass
class LocalClass:
    class_id: str
    predicate: dict[str, Any]
    stored_result: str
    support: dict[str, Any]
    status: str = "ACTIVE"
    revision: int = 1
    parent_id: str | None = None

    def matches(self, request: Mapping[str, Any]) -> bool:
        return self.status == "ACTIVE" and eval_relation(self.predicate, request)

    def stable_hash(self) -> str:
        return sha256_json(
            {
                "class_id": self.class_id,
                "predicate": self.predicate,
                "stored_result": self.stored_result,
                "support": self.support,
                "status": self.status,
                "revision": self.revision,
                "parent_id": self.parent_id,
            }
        )


class ClassRegistry:
    def __init__(self, store: StateStore, envelope: SupportEnvelope) -> None:
        self.store = store
        self.envelope = envelope
        self.classes: dict[str, LocalClass] = {}

    def install(self, item: LocalClass) -> None:
        self.classes[item.class_id] = item
        self.store.upsert_class(item)

    def route(self, prepared_state: Mapping[str, Any]) -> dict[str, Any]:
        in_support, reasons = self.envelope.contains(prepared_state)
        if not in_support:
            return {"route": "ORIGIN_OOD", "reasons": reasons, "class_id": None, "result": None}
        req = prepared_state["request"]
        matches = [item for item in self.classes.values() if item.matches(req)]
        if len(matches) != 1:
            return {
                "route": "ORIGIN_AMBIGUOUS",
                "reasons": [f"matching_classes={len(matches)}"],
                "class_id": None,
                "result": None,
            }
        item = matches[0]
        return {
            "route": "LOCAL_BYPASS",
            "reasons": [],
            "class_id": item.class_id,
            "result": item.stored_result,
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            class_id: {
                "class": asdict(item),
                "hash": item.stable_hash(),
            }
            for class_id, item in sorted(self.classes.items())
        }


# CLAIM_1_A_CODE — maintain stored result + executable relational predicate.
def install_initial_classes(
    *, store: StateStore, registry: ClassRegistry, initial_allow_relation: dict[str, Any],
    allow_source_execution: Mapping[str, Any], deny_source_execution: Mapping[str, Any],
) -> tuple[LocalClass, LocalClass]:
    support = registry.envelope.to_json()
    if allow_source_execution["result"] != "ALLOW" or deny_source_execution["result"] != "DENY":
        raise AssertionError("Initial cache sources must be completed executions of the two classes")
    if not eval_relation(initial_allow_relation, allow_source_execution["prepared"]["request"]):
        raise AssertionError("ALLOW source does not satisfy its guard")
    if eval_relation(initial_allow_relation, deny_source_execution["prepared"]["request"]):
        raise AssertionError("DENY source does not satisfy its guard")
    allow_class = LocalClass(
        class_id="C_ALLOW_BALANCE",
        predicate=initial_allow_relation,
        stored_result=str(allow_source_execution["result"]),
        support=support,
    )
    deny_class = LocalClass(
        class_id="C_DENY_BROAD",
        predicate=not_spec(initial_allow_relation),
        stored_result=str(deny_source_execution["result"]),
        support=support,
    )
    registry.install(allow_class)
    registry.install(deny_class)
    for item, execution in ((allow_class, allow_source_execution), (deny_class, deny_source_execution)):
        if not execution["checkpoint_ids"] or execution["trace"][-1]["stage_name"] != "opaque_origin":
            raise AssertionError("Cache source must have origin completion and restorable checkpoints")
        store.log_event("BRIDGE", "cache_bound_to_completed_execution", {
            "cache_entry_id": item.class_id,
            "cache_source_execution_id": execution["request"]["request_id"],
            "cached_origin_result": item.stored_result,
            "guard_class_id": item.class_id,
            "guard_revision": item.revision,
            "guard_predicate": item.predicate,
            "source_prepared_request": execution["prepared"]["request"],
            "source_completed_trace": execution["trace"],
            "source_checkpoint_ids": execution["checkpoint_ids"],
        })
    store.log_event(
        "CLAIM_1_A",
        "maintained_local_classes",
        {
            "classes": [asdict(allow_class), asdict(deny_class)],
            "stored_results": [allow_class.stored_result, deny_class.stored_result],
            "predicates_executable": True,
        },
    )
    return allow_class, deny_class


# ---------------------------------------------------------------------------
# Workflow execution and trace-selected checkpoint replay
# ---------------------------------------------------------------------------

@dataclass
class WorkflowEndpoints:
    normalize: str
    context: str
    prepare: str
    origin: str


class Workflow:
    def __init__(
        self,
        *,
        endpoints: WorkflowEndpoints,
        client: JsonHttpClient,
        store: StateStore,
    ) -> None:
        self.endpoints = endpoints
        self.client = client
        self.store = store

    def execute_to_pre_origin(
        self, request: dict[str, Any], *, mode: str, request_id: str | None = None,
        store_checkpoints: bool = True
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
        request_id = request_id or str(request.get("request_id") or uuid.uuid4().hex)
        trace: list[dict[str, Any]] = []
        checkpoint_ids: list[str] = []

        normalized = self.client.post(
            self.endpoints.normalize, {"request": request}, mode=mode, service="normalize"
        )
        trace.append(
            {
                "stage_index": 1,
                "stage_name": "normalize",
                "side_effect_free": True,
                "network_service_invocation": True,
                "mutable_fields": list(RAW_FIELDS),
            }
        )
        if store_checkpoints:
            checkpoint_ids.append(
                self.store.add_checkpoint(
                    request_id=request_id,
                    stage_index=1,
                    stage_name="normalize",
                    state=normalized,
                    trace=trace,
                    safe=True,
                )
            )

        contextual = self.client.post(
            self.endpoints.context,
            {"request": normalized["request"]},
            mode=mode,
            service="context",
        )
        trace.append(
            {
                "stage_index": 2,
                "stage_name": "context",
                "side_effect_free": True,
                "network_service_invocation": True,
                "mutable_fields": list(RAW_FIELDS),
            }
        )
        if store_checkpoints:
            checkpoint_ids.append(
                self.store.add_checkpoint(
                    request_id=request_id,
                    stage_index=2,
                    stage_name="context",
                    state=contextual,
                    trace=trace,
                    safe=True,
                )
            )

        prepared = self.client.post(
            self.endpoints.prepare,
            {"request": contextual["request"]},
            mode=mode,
            service="prepare",
        )
        trace.append(
            {
                "stage_index": 3,
                "stage_name": "prepare",
                "side_effect_free": True,
                "network_service_invocation": True,
                "mutable_fields": prepared["mutable_raw_coordinates"],
                "exposed_runtime_dependencies": prepared["exposed_runtime_dependencies"],
                "exposed_relation_dependencies": prepared["exposed_relation_dependencies"],
            }
        )
        if store_checkpoints:
            checkpoint_ids.append(
                self.store.add_checkpoint(
                    request_id=request_id,
                    stage_index=3,
                    stage_name="pre_origin",
                    state=prepared,
                    trace=trace,
                    safe=True,
                )
            )
        return prepared, trace, checkpoint_ids

    def execute_origin_from_prepared(self, prepared: Mapping[str, Any], *, mode: str) -> str:
        response = self.client.post(
            self.endpoints.origin,
            {"request": dict(prepared["request"])},
            mode=mode,
            service="opaque_origin",
        )
        return str(response["result"])

    def execute_full(self, request: dict[str, Any], *, mode: str) -> dict[str, Any]:
        prepared, trace, checkpoint_ids = self.execute_to_pre_origin(request, mode=mode)
        result = self.execute_origin_from_prepared(prepared, mode=mode)
        trace_with_origin = trace + [
            {
                "stage_index": 4,
                "stage_name": "opaque_origin",
                "side_effect_free": True,
                "network_service_invocation": True,
                "opaque": True,
            }
        ]
        return {
            "request": request,
            "prepared": prepared,
            "result": result,
            "trace": trace_with_origin,
            "checkpoint_ids": checkpoint_ids,
        }


# CLAIM_1_B_CODE — return stored result while bypassing opaque-node invocation.
def execute_with_gateway(
    *,
    workflow: Workflow,
    registry: ClassRegistry,
    store: StateStore,
    request: dict[str, Any],
    mode: str,
    store_checkpoints: bool = True,
    log_bypass_event: bool = True,
) -> dict[str, Any]:
    prepared, trace, checkpoint_ids = workflow.execute_to_pre_origin(
        request, mode=mode, store_checkpoints=store_checkpoints
    )
    origin_before = workflow.client.metrics.snapshot_count(service="opaque_origin")
    route = registry.route(prepared)
    if route["route"] == "LOCAL_BYPASS":
        result = route["result"]
    else:
        result = workflow.execute_origin_from_prepared(prepared, mode=mode)
    origin_after = workflow.client.metrics.snapshot_count(service="opaque_origin")
    bypassed = route["route"] == "LOCAL_BYPASS" and origin_after == origin_before
    if bypassed and log_bypass_event:
        store.log_event(
            "CLAIM_1_B",
            "stored_result_returned_and_origin_bypassed",
            {
                "request": request,
                "class_id": route["class_id"],
                "stored_result": result,
                "opaque_origin_calls_during_primary_path": origin_after - origin_before,
                "checkpoint_ids": checkpoint_ids,
            },
        )
    return {
        "request": request,
        "prepared": prepared,
        "trace": trace,
        "checkpoint_ids": checkpoint_ids,
        "route": route,
        "result": result,
        "bypassed": bypassed,
    }


# CLAIM_1_C_CODE — trusted verification obtains a non-equivalent origin result.
def trusted_verify(
    *, workflow: Workflow, store: StateStore, prepared: Mapping[str, Any], reused_result: str
) -> dict[str, Any]:
    origin_result = workflow.execute_origin_from_prepared(prepared, mode="trusted_verification")
    equivalent = origin_result == reused_result
    payload = {
        "reused_result": reused_result,
        "origin_result": origin_result,
        "equivalent": equivalent,
        "verification": "synchronous authoritative reinvocation",
    }
    verification_event_sequence = store.log_event(
        "CLAIM_1_C",
        "trusted_verification_mismatch" if not equivalent else "trusted_verification_match",
        payload,
    )
    payload["verification_event_sequence"] = verification_event_sequence
    return payload


# CLAIM_1_D_CODE — select the latest safe trace checkpoint preceding origin.
def select_latest_safe_checkpoint(
    *,
    store: StateStore,
    request_id: str,
    substituted_fields: set[str],
) -> dict[str, Any]:
    candidates = store.checkpoints_for_request(request_id)
    evaluated: list[dict[str, Any]] = []
    selected: dict[str, Any] | None = None
    for cp in sorted(candidates, key=lambda item: item["stage_index"], reverse=True):
        state = cp["state"]
        trace_tail = cp["trace"][-1]
        mutable = set(trace_tail.get("mutable_fields", []))
        valid = (
            cp["safe"]
            and substituted_fields.issubset(mutable)
            and state.get("node_version", NODE_VERSION) == NODE_VERSION
        )
        evaluated.append(
            {
                "checkpoint_id": cp["checkpoint_id"],
                "stage_index": cp["stage_index"],
                "stage_name": cp["stage_name"],
                "valid": valid,
                "mutable_fields": sorted(mutable),
            }
        )
        if valid and selected is None:
            selected = cp
    if selected is None:
        raise RuntimeError("No safe checkpoint found")
    omitted = [
        stage["stage_name"]
        for stage in selected["trace"]
        if stage.get("network_service_invocation")
    ]
    payload = {
        "selected_checkpoint_id": selected["checkpoint_id"],
        "selected_stage_index": selected["stage_index"],
        "selected_stage_name": selected["stage_name"],
        "substituted_fields": sorted(substituted_fields),
        "omitted_prior_network_stages": omitted,
        "suffix_network_stages": ["opaque_origin"],
        "candidate_evaluation": evaluated,
    }
    store.log_event("CLAIM_1_D", "trace_selected_latest_safe_checkpoint", payload)
    return {"checkpoint": selected, "selection": payload}


def restore_and_substitute(
    *, store: StateStore, checkpoint_id: str, replacements: Mapping[str, Any]
) -> tuple[dict[str, Any], float]:
    started = time.perf_counter_ns()
    cp = store.get_checkpoint(checkpoint_id)
    state = json.loads(canonical_json(cp["state"]))
    for field, value in replacements.items():
        state["request"][field] = value
        if "opaque_payload" in state and field in RAW_FIELDS:
            state["opaque_payload"][field] = value
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    return state, elapsed_ms


# ---------------------------------------------------------------------------
# Counterfactual probe synthesis
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Hypothesis:
    gate: str
    balance_coef: int
    credit_coef: int
    offset: int

    def predict_allow_recovery(self, request: Mapping[str, Any]) -> bool:
        gate_ok = {
            "always": True,
            "vip": bool(request["vip"]),
            "not_vip": not bool(request["vip"]),
        }[self.gate]
        return gate_ok and (
            self.balance_coef * int(request["balance"])
            + self.credit_coef * int(request["credit"])
            + self.offset
            >= int(request["amount"])
        )

    def expression(self) -> str:
        left: list[str] = []
        if self.balance_coef:
            left.append("balance" if self.balance_coef == 1 else f"{self.balance_coef}*balance")
        if self.credit_coef:
            left.append("credit" if self.credit_coef == 1 else f"{self.credit_coef}*credit")
        if self.offset:
            left.append(str(self.offset))
        relation = " + ".join(left) + " >= amount"
        return relation if self.gate == "always" else f"{self.gate} AND ({relation})"

    def relation_spec(self) -> dict[str, Any]:
        relation = relation_spec(self.balance_coef, self.credit_coef, self.offset)
        if self.gate == "always":
            return relation
        return and_spec(field_eq_spec("vip", self.gate == "vip"), relation)

    def complexity(self) -> tuple[int, int, int, str]:
        return (
            int(self.gate != "always") + int(self.balance_coef != 0) + int(self.credit_coef != 0),
            abs(self.offset),
            self.balance_coef + self.credit_coef,
            self.expression(),
        )


def hypothesis_space() -> list[Hypothesis]:
    return [
        Hypothesis(gate, a, b, offset)
        for gate in ("always", "vip", "not_vip")
        for a in range(0, 3)
        for b in range(0, 3)
        if a or b
        for offset in range(-3, 4)
    ]


def initial_relation_candidates() -> list[dict[str, Any]]:
    # Initial synthesis is restricted to exposed field-level metadata.
    return [relation_spec(a, 0, offset) for a in (1, 2) for offset in range(-2, 3)]


def synthesize_initial_relation(calibration: Sequence[dict[str, Any]]) -> dict[str, Any]:
    consistent: list[dict[str, Any]] = []
    for candidate in initial_relation_candidates():
        errors = sum(
            eval_relation(candidate, item["request"]) != (item["result"] == "ALLOW")
            for item in calibration
        )
        if errors == 0:
            consistent.append(candidate)
    if not consistent:
        raise RuntimeError("No initial relation fits calibration")
    consistent.sort(
        key=lambda spec: (
            abs(int(spec["offset"])),
            int(spec["balance_coef"]),
            canonical_json(spec),
        )
    )
    return consistent[0]


def probe_key(req: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(req[field] for field in RAW_FIELDS)


def changed_fields(base: Mapping[str, Any], candidate: Mapping[str, Any]) -> list[str]:
    return [field for field in RAW_FIELDS if base[field] != candidate[field]]


def binary_entropy(true_count: int, total: int) -> float:
    if true_count == 0 or true_count == total:
        return 0.0
    p = true_count / total
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def candidate_probe_pool(base: Mapping[str, Any]) -> list[dict[str, Any]]:
    balances = sorted({0, 10, 20, 25, 30, 35, 40, 45, 50, 55, 59, 60, 65, 70})
    credits = sorted({0, 5, 10, 15, 20, 25, 30, 35, 40, 50})
    amounts = sorted({40, 50, 55, 60, 65, 70, 75, 80})
    pool: list[dict[str, Any]] = []
    for balance in balances:
        for credit in credits:
            for amount in amounts:
                for vip in (False, True):
                    if balance >= amount:
                        continue  # remain inside the affected initial DENY class
                    req = dict(base)
                    req.update(balance=balance, credit=credit, amount=amount, vip=vip)
                    pool.append(req)
    return pool


def choose_information_probe(
    *, remaining: Sequence[Hypothesis], pool: Sequence[dict[str, Any]], used: set[tuple[Any, ...]], base: Mapping[str, Any]
) -> dict[str, Any] | None:
    best: tuple[tuple[float, int, int, tuple[Any, ...]], dict[str, Any]] | None = None
    for req in pool:
        key = probe_key(req)
        if key in used:
            continue
        predictions = [h.predict_allow_recovery(req) for h in remaining]
        entropy = binary_entropy(sum(predictions), len(predictions))
        if entropy == 0.0:
            continue
        delta_count = len(changed_fields(base, req))
        numeric_distance = sum(abs(int(req[f]) - int(base[f])) for f in ("balance", "credit", "amount"))
        score = (entropy, -delta_count, -numeric_distance, tuple(-int(bool(x)) if isinstance(x, bool) else -int(x) for x in key))
        if best is None or score > best[0]:
            best = (score, req)
    return None if best is None else dict(best[1])


def hybrid_request(
    *, base: Mapping[str, Any], donor: Mapping[str, Any], take_from_donor: Sequence[str]
) -> dict[str, Any]:
    req = dict(base)
    for field in take_from_donor:
        req[field] = donor[field]
    return req


def derive_execution_pair_delta(
    *, first: Mapping[str, Any], second: Mapping[str, Any],
    cache_class: LocalClass, verification: Mapping[str, Any], store: StateStore,
) -> dict[str, Any]:
    """Compute differences from completed E1 and the actual E2 reuse path."""
    first_req = dict(first["prepared"]["request"])
    second_req = dict(second["prepared"]["request"])
    if first["result"] != cache_class.stored_result or second["result"] != cache_class.stored_result:
        raise AssertionError("E1 origin result must be the value reused for E2")
    if not second["bypassed"] or second["route"]["class_id"] != cache_class.class_id:
        raise AssertionError("E2 did not reuse the cache entry sourced from E1")
    if not eval_relation(cache_class.predicate, first_req) or not eval_relation(cache_class.predicate, second_req):
        raise AssertionError("Both executions must satisfy the original reuse guard")
    if verification["equivalent"] or verification["reused_result"] != first["result"]:
        raise AssertionError("Pair must be supported by an actual mismatch verification")
    for field in ("node_version", "tenant_id", "execution_context", "side_effect_signature"):
        if first["prepared"][field] != second["prepared"][field]:
            raise AssertionError(f"This bounded bridge requires a common context: {field}")
    differences = {
        field: {"first_value": first_req[field], "second_value": second_req[field]}
        for field in RAW_FIELDS if first_req[field] != second_req[field]
    }
    if not differences:
        raise AssertionError("The selected pair must have a nonempty observable delta")
    record = {
        "first_execution_id": first_req["request_id"],
        "second_execution_id": second_req["request_id"],
        "cache_entry_id": cache_class.class_id,
        "guard_class_id": cache_class.class_id,
        "guard_revision_at_reuse": cache_class.revision,
        "cached_origin_result": first["result"],
        "first_request": first_req,
        "second_request": second_req,
        "first_completed_trace": first["trace"],
        "first_checkpoint_ids": first["checkpoint_ids"],
        "second_trace": second["trace"],
        "second_checkpoint_ids": second["checkpoint_ids"],
        "comparison_coordinates": list(RAW_FIELDS),
        "differences": differences,
        "equivalence_rule": "exact decision label equality",
        "verification": dict(verification),
    }
    record["delta_id"] = "delta-" + sha256_json({
        "first_execution_id": record["first_execution_id"],
        "second_execution_id": record["second_execution_id"],
        "differences": differences,
    })[:20]
    record["pair_event_sequence"] = store.log_event("BRIDGE", "execution_pair_delta_computed", record)
    return record


def paired_seed_requests(delta_record: Mapping[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, str], list[str]]]:
    """Reconstruct the four existing raw seeds as E1 plus actual subsets of delta."""
    first_req = delta_record["first_request"]
    differences = delta_record["differences"]
    seeds = []
    for kind, retained_first_coordinate in (
        ("single_coordinate", "vip"), ("hybrid", "credit"),
        ("hybrid", "balance"), ("hybrid", "amount"),
    ):
        if retained_first_coordinate not in differences:
            raise AssertionError("Frozen paired seed requires this coordinate to differ")
        selected = [field for field in differences if field != retained_first_coordinate]
        if not selected or len(selected) >= len(differences):
            raise AssertionError("Frozen paired seed must use a nonempty proper subset of delta")
        request = dict(first_req)
        for field in selected:
            request[field] = differences[field]["second_value"]
        source_map = {
            field: delta_record["second_execution_id"] if field in selected else delta_record["first_execution_id"]
            for field in RAW_FIELDS
        }
        seeds.append((kind, request, source_map, selected))
    return seeds


@dataclass
class ProbeObservation:
    probe_id: str
    kind: str
    source_map: dict[str, str]
    request: dict[str, Any]
    changed_fields: list[str]
    suffix_result: str
    full_result: str
    outputs_identical: bool
    checkpoint_restore_ms: float
    suffix_total_ms: float
    full_total_ms: float
    candidates_before: int
    candidates_after: int


# CLAIM_1_E_CODE — execute multiple raw-coordinate counterfactual suffix probes.
def execute_probe(
    *,
    workflow: Workflow,
    store: StateStore,
    checkpoint_id: str,
    base_request: Mapping[str, Any],
    request: dict[str, Any],
    kind: str,
    source_map: dict[str, str],
    probe_id: str,
    candidates_before: int,
    remaining: Sequence[Hypothesis],
    paired_delta: Mapping[str, Any] | None = None,
    selected_delta_fields: Sequence[str] | None = None,
) -> tuple[ProbeObservation, list[Hypothesis]]:
    if paired_delta is None:
        if selected_delta_fields is not None:
            raise AssertionError("A paired subset requires its computed delta")
        replacements = {field: request[field] for field in RAW_FIELDS}
    else:
        selected = list(selected_delta_fields or [])
        differences = paired_delta["differences"]
        if not selected or len(selected) != len(set(selected)) or not set(selected) < set(differences):
            raise AssertionError("Invalid nonempty proper delta subset")
        first_cp = store.get_checkpoint(checkpoint_id)
        if first_cp["request_id"] != paired_delta["first_execution_id"]:
            raise AssertionError("Paired probe must restore the checkpoint of E1")
        if first_cp["state"]["request"] != paired_delta["first_request"]:
            raise AssertionError("Restored checkpoint does not contain the recorded E1 state")
        replacements = {field: differences[field]["second_value"] for field in selected}
    suffix_started = time.perf_counter_ns()
    restored, restore_ms = restore_and_substitute(
        store=store, checkpoint_id=checkpoint_id, replacements=replacements
    )
    if any(restored["request"][field] != request[field] for field in RAW_FIELDS):
        raise AssertionError("Checkpoint application and generated raw probe state differ")
    if paired_delta is not None:
        for field, value in paired_delta["first_request"].items():
            if field not in replacements and restored["request"][field] != value:
                raise AssertionError("A paired probe modified an unselected E1 coordinate")
    suffix_result = workflow.execute_origin_from_prepared(restored, mode="counterfactual_suffix_probe")
    suffix_total_ms = (time.perf_counter_ns() - suffix_started) / 1_000_000.0
    full_started = time.perf_counter_ns()
    full_request = dict(restored["request"])
    full = workflow.execute_full(full_request, mode="counterfactual_full_replay_baseline")
    full_total_ms = (time.perf_counter_ns() - full_started) / 1_000_000.0
    full_result = full["result"]
    if suffix_result != full_result:
        raise AssertionError("Suffix and full replay probe outputs differ")
    if full["prepared"]["request"] != restored["request"]:
        raise AssertionError("Full replay and suffix must send identical origin requests")
    if paired_delta is not None:
        store.log_event("BRIDGE", "computed_delta_subset_applied_to_E1_checkpoint", {
            "probe_id": probe_id,
            "delta_id": paired_delta["delta_id"],
            "pair_event_sequence": paired_delta["pair_event_sequence"],
            "first_execution_id": paired_delta["first_execution_id"],
            "second_execution_id": paired_delta["second_execution_id"],
            "checkpoint_id": checkpoint_id,
            "selected_delta_fields": list(selected_delta_fields or []),
            "actual_replacements": replacements,
            "generation_method": "E1 checkpoint plus selected E2 coordinate values",
            "historical_probe_kind_relative_to_E2": kind,
            "source_map": source_map,
            "restored_request": restored["request"],
            "full_replay_request": full_request,
            "suffix_result": suffix_result,
            "full_result": full_result,
            "origin_request_identical": True,
            "unselected_E1_coordinates_preserved": True,
        })
    target_allow = suffix_result == "ALLOW"
    filtered = [h for h in remaining if h.predict_allow_recovery(request) == target_allow]
    observation = ProbeObservation(
        probe_id=probe_id,
        kind=kind,
        source_map=source_map,
        request=full_request,
        changed_fields=changed_fields(base_request, request),
        suffix_result=suffix_result,
        full_result=full_result,
        outputs_identical=True,
        checkpoint_restore_ms=restore_ms,
        suffix_total_ms=suffix_total_ms,
        full_total_ms=full_total_ms,
        candidates_before=candidates_before,
        candidates_after=len(filtered),
    )
    store.log_event(
        "CLAIM_1_E",
        "counterfactual_suffix_probe",
        {
            **asdict(observation),
            "checkpoint_id": checkpoint_id,
            "executed_suffix": ["opaque_origin"],
            "omitted_prior_network_stages": ["normalize", "context", "prepare"],
            "sandbox_mode": True,
        },
    )
    return observation, filtered


# CLAIM_1_F_CODE — synthesize a new executable relation over raw coordinates.
def synthesize_modified_relation(
    *,
    workflow: Workflow,
    store: StateStore,
    checkpoint_id: str,
    mismatch_request: dict[str, Any],
    paired_delta: Mapping[str, Any],
    exposed_metadata: Mapping[str, Any],
) -> tuple[Hypothesis, list[ProbeObservation]]:
    hypotheses = hypothesis_space()
    observations: list[ProbeObservation] = []
    used: set[tuple[Any, ...]] = set()

    # The original four raw states, now constructed from E1 and the computed
    # E1/E2 delta. Later adaptive and validation states have separate origins.
    seeded = paired_seed_requests(paired_delta)

    # The verified mismatch itself is an observed labelled example, but not
    # counted as a counterfactual probe.
    hypotheses = [h for h in hypotheses if h.predict_allow_recovery(mismatch_request)]
    used.add(probe_key(mismatch_request))

    for index, (kind, req, source_map, selected_fields) in enumerate(seeded, start=1):
        if int(req["balance"]) >= int(req["amount"]):
            continue
        before = len(hypotheses)
        obs, hypotheses = execute_probe(
            workflow=workflow,
            store=store,
            checkpoint_id=checkpoint_id,
            base_request=mismatch_request,
            request=req,
            kind=kind,
            source_map=source_map,
            probe_id=f"P{index:02d}",
            candidates_before=before,
            remaining=hypotheses,
            paired_delta=paired_delta,
            selected_delta_fields=selected_fields,
        )
        observations.append(obs)
        used.add(probe_key(req))

    pool = candidate_probe_pool(mismatch_request)
    adaptive_index = len(observations) + 1
    while len(hypotheses) > 1 and adaptive_index <= 24:
        req = choose_information_probe(
            remaining=hypotheses,
            pool=pool,
            used=used,
            base=mismatch_request,
        )
        if req is None:
            break
        before = len(hypotheses)
        obs, hypotheses = execute_probe(
            workflow=workflow,
            store=store,
            checkpoint_id=checkpoint_id,
            base_request=mismatch_request,
            request=req,
            kind="adaptive_disagreement",
            source_map={field: "synthesizer" for field in RAW_FIELDS},
            probe_id=f"P{adaptive_index:02d}",
            candidates_before=before,
            remaining=hypotheses,
        )
        observations.append(obs)
        used.add(probe_key(req))
        adaptive_index += 1

    if not hypotheses:
        raise RuntimeError("All relational hypotheses eliminated")
    hypotheses = sorted(hypotheses, key=Hypothesis.complexity)
    winner = hypotheses[0]

    # Frozen validation probes around and away from the inferred boundary.
    validation_states: list[dict[str, Any]] = []
    for balance, credit, delta, vip in [
        (35, 25, -1, True),
        (35, 25, 0, True),
        (35, 25, 1, True),
        (59, 0, -1, True),
        (59, 0, 0, True),
        (59, 0, 1, True),
        (20, 40, -1, True),
        (20, 40, 0, True),
        (20, 40, 1, True),
        (10, 50, -1, False),
        (10, 50, 0, False),
        (10, 50, 1, False),
        (45, 5, -1, True),
        (45, 5, 0, True),
        (45, 5, 1, True),
        (30, 0, 40, False),
    ]:
        amount = balance + credit + delta
        if amount <= balance:
            amount = balance + 1
        req = dict(mismatch_request)
        req.update(balance=balance, credit=credit, amount=amount, vip=vip)
        if probe_key(req) not in used:
            validation_states.append(req)

    for req in validation_states:
        before = 1
        obs, filtered = execute_probe(
            workflow=workflow,
            store=store,
            checkpoint_id=checkpoint_id,
            base_request=mismatch_request,
            request=req,
            kind="frozen_validation",
            source_map={field: "validation_grid" for field in RAW_FIELDS},
            probe_id=f"P{len(observations)+1:02d}",
            candidates_before=before,
            remaining=[winner],
        )
        if not filtered:
            raise AssertionError("Synthesized predicate failed frozen validation")
        observations.append(obs)
        used.add(probe_key(req))

    spec = winner.relation_spec()
    raw_coords = sorted(set(spec.get("raw_coordinates", [])))
    # For conjunctions, collect nested raw-coordinate declarations.
    if spec["kind"] == "and":
        raw_coords = sorted(
            {
                coordinate
                for arg in spec["args"]
                for coordinate in arg.get("raw_coordinates", [])
            }
        )
    relation_signature = winner.expression()
    exposed_relations = set(exposed_metadata.get("exposed_relation_dependencies", []))
    absent_from_metadata = relation_signature not in exposed_relations
    if len(raw_coords) < 2 or not absent_from_metadata:
        raise AssertionError("Claim-1 relational-predicate condition not satisfied")

    store.log_event(
        "CLAIM_1_F",
        "modified_relational_predicate_synthesized",
        {
            "winner": asdict(winner),
            "expression": relation_signature,
            "executable_predicate": spec,
            "raw_coordinates": raw_coords,
            "probe_count": len(observations),
            "relation_absent_from_initial_execution_metadata": absent_from_metadata,
            "initial_exposed_runtime_dependencies": exposed_metadata.get(
                "exposed_runtime_dependencies", []
            ),
            "initial_exposed_relation_dependencies": list(exposed_relations),
        },
    )
    return winner, observations


# CLAIM_1_G_CODE — modify only the local class associated with the mismatch.
def refine_only_affected_class(
    *,
    store: StateStore,
    registry: ClassRegistry,
    affected_class_id: str,
    winner: Hypothesis,
) -> dict[str, Any]:
    before = registry.snapshot()
    affected = registry.classes[affected_class_id]
    affected.status = "RETIRED_REFINED"
    affected.revision += 1
    registry.install(affected)

    original_deny = affected.predicate
    recovery_condition = winner.relation_spec()
    allow_child = LocalClass(
        class_id="C_ALLOW_VIP_RECOVERY",
        parent_id=affected_class_id,
        predicate=and_spec(original_deny, recovery_condition),
        stored_result="ALLOW",
        support=registry.envelope.to_json(),
        status="ACTIVE",
        revision=1,
    )
    deny_child = LocalClass(
        class_id="C_DENY_REFINED",
        parent_id=affected_class_id,
        predicate=and_spec(original_deny, not_spec(recovery_condition)),
        stored_result="DENY",
        support=registry.envelope.to_json(),
        status="ACTIVE",
        revision=1,
    )
    registry.install(allow_child)
    registry.install(deny_child)
    after = registry.snapshot()

    unaffected_id = "C_ALLOW_BALANCE"
    unaffected_unchanged = before[unaffected_id]["hash"] == after[unaffected_id]["hash"]
    changed_existing_ids = [
        class_id
        for class_id in before
        if before[class_id]["hash"] != after[class_id]["hash"]
    ]
    if changed_existing_ids != [affected_class_id] or not unaffected_unchanged:
        raise AssertionError("Refinement was not local to the affected class")

    payload = {
        "affected_class_id": affected_class_id,
        "changed_existing_class_ids": changed_existing_ids,
        "new_child_class_ids": [allow_child.class_id, deny_child.class_id],
        "unaffected_class_id": unaffected_id,
        "unaffected_class_hash_before": before[unaffected_id]["hash"],
        "unaffected_class_hash_after": after[unaffected_id]["hash"],
        "unaffected_class_unchanged": unaffected_unchanged,
        "before": before,
        "after": after,
    }
    store.log_event("CLAIM_1_G", "affected_local_class_only_refined", payload)
    return payload


# ---------------------------------------------------------------------------
# Data generation and end-to-end experiment
# ---------------------------------------------------------------------------


def base_request(
    *,
    request_id: str,
    balance: int,
    credit: int,
    amount: int,
    vip: bool,
    tenant_id: str = TENANT,
    execution_context: str = EXECUTION_CONTEXT,
    node_version: str = NODE_VERSION,
) -> dict[str, Any]:
    return {
        "request_id": request_id,
        "balance": balance,
        "credit": credit,
        "amount": amount,
        "vip": vip,
        "tenant_id": tenant_id,
        "execution_context": execution_context,
        "node_version": node_version,
    }


def generate_calibration(rng: random.Random, n: int = 80) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # Fixed donors and boundary anchors.
    fixed = [
        base_request(request_id="cal-donor-1", balance=25, credit=0, amount=70, vip=False),
        base_request(request_id="cal-donor-2", balance=35, credit=10, amount=60, vip=True),
        base_request(request_id="cal-allow-1", balance=70, credit=0, amount=60, vip=False),
        base_request(request_id="cal-allow-2", balance=65, credit=20, amount=60, vip=True),
    ]
    rows.extend(fixed)
    while len(rows) < n:
        vip = rng.random() < 0.30
        balance = rng.randint(5, 100)
        credit = rng.randint(0, 50)
        # Exclude the hidden recovery region during calibration.
        if vip and rng.random() < 0.50:
            amount = rng.randint(1, balance)  # obvious ALLOW
        elif vip:
            amount = rng.randint(balance + credit + 1, min(200, balance + credit + 70))
        else:
            # Non-VIP credit is deliberately sometimes large but semantically ignored.
            if rng.random() < 0.5:
                amount = rng.randint(1, balance)
            else:
                amount = rng.randint(balance + 1, min(200, balance + 80))
        rows.append(
            base_request(
                request_id=f"cal-{len(rows):03d}",
                balance=balance,
                credit=credit,
                amount=amount,
                vip=vip,
            )
        )
    return rows


def generate_holdout(rng: random.Random, n: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i in range(n):
        vip = rng.random() < 0.30
        balance = rng.randint(0, 200)
        credit = rng.randint(0, 100)
        amount = rng.randint(0, 200)
        rows.append(
            base_request(
                request_id=f"hold-{i:05d}",
                balance=balance,
                credit=credit,
                amount=amount,
                vip=vip,
            )
        )
    return rows



def exhaustive_guard_grid(registry: ClassRegistry) -> dict[str, Any]:
    """Finite frozen grid validation of the refined executable quotient."""
    tested = 0
    false_local = 0
    ambiguous_or_origin = 0
    class_counts: Counter[str] = Counter()
    for balance in range(0, 101, 5):
        for credit in range(0, 51, 5):
            for amount in range(0, 101, 5):
                for vip in (False, True):
                    request = base_request(
                        request_id=f"grid-{balance}-{credit}-{amount}-{int(vip)}",
                        balance=balance, credit=credit, amount=amount, vip=vip
                    )
                    prepared = {
                        "request": request,
                        "node_version": NODE_VERSION,
                        "tenant_id": TENANT,
                        "execution_context": EXECUTION_CONTEXT,
                        "side_effect_signature": SIDE_EFFECT_SIGNATURE,
                    }
                    route = registry.route(prepared)
                    tested += 1
                    if route["route"] != "LOCAL_BYPASS":
                        ambiguous_or_origin += 1
                        continue
                    class_counts[str(route["class_id"])] += 1
                    if route["result"] != opaque_policy_reference(request):
                        false_local += 1
    if false_local or ambiguous_or_origin:
        raise AssertionError(
            f"Refined quotient failed frozen grid: false={false_local}, nonlocal={ambiguous_or_origin}"
        )
    return {
        "tested_states": tested,
        "false_local_decisions": false_local,
        "nonlocal_or_ambiguous_states": ambiguous_or_origin,
        "class_counts": dict(class_counts),
        "grid": {
            "balance": "0..100 step 5",
            "credit": "0..50 step 5",
            "amount": "0..100 step 5",
            "vip": [False, True],
        },
    }

def deterministic_audit(request_id: str, rate_percent: int = 2) -> bool:
    digest = hashlib.sha256(request_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") % 100 < rate_percent


# CLAIM_1_H_CODE — use the modified predicate for future invoke/bypass; OOD fails closed.
def run_future_control(
    *,
    workflow: Workflow,
    registry: ClassRegistry,
    store: StateStore,
    requests: Sequence[dict[str, Any]],
    ood_requests: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    counters = Counter()
    class_counts = Counter()
    audit_mismatches = 0
    offline_false_local = 0

    for request in list(requests) + list(ood_requests):
        outcome = execute_with_gateway(
            workflow=workflow,
            registry=registry,
            store=store,
            request=request,
            mode="future_active_traffic",
            store_checkpoints=False,
            log_bypass_event=False,
        )
        route = outcome["route"]["route"]
        counters[route] += 1
        if outcome["route"]["class_id"]:
            class_counts[outcome["route"]["class_id"]] += 1
        truth = opaque_policy_reference(request)  # offline evaluation only
        if route == "LOCAL_BYPASS" and outcome["result"] != truth:
            offline_false_local += 1
        if route == "LOCAL_BYPASS" and deterministic_audit(request["request_id"]):
            audit_result = workflow.execute_origin_from_prepared(
                outcome["prepared"], mode="future_sampled_audit"
            )
            counters["AUDITS"] += 1
            if audit_result != outcome["result"]:
                audit_mismatches += 1
                class_id = outcome["route"]["class_id"]
                if class_id is not None:
                    registry.classes[class_id].status = "QUARANTINED"
                    registry.classes[class_id].revision += 1
                    registry.install(registry.classes[class_id])
        if route.startswith("ORIGIN_") and outcome["result"] != truth:
            raise AssertionError("Origin route differed from offline reference")

    if offline_false_local != 0 or audit_mismatches != 0:
        raise AssertionError("Post-refinement future control produced a mismatch")
    if counters["ORIGIN_OOD"] != len(ood_requests):
        raise AssertionError("Not all OOD requests were routed to origin")

    payload = {
        "future_in_support_requests": len(requests),
        "future_ood_requests": len(ood_requests),
        "route_counts": dict(counters),
        "local_class_counts": dict(class_counts),
        "offline_false_local_decisions": offline_false_local,
        "sampled_audit_mismatches": audit_mismatches,
        "ood_origin_route_rate": counters["ORIGIN_OOD"] / max(1, len(ood_requests)),
        "modified_predicates_control_future_invoke_bypass": True,
    }
    store.log_event("CLAIM_1_H", "future_invoke_bypass_and_ood_control", payload)
    return payload


def write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fieldnames})


def source_marker_lines(source_path: Path) -> dict[str, int]:
    markers: dict[str, int] = {}
    for number, line in enumerate(source_path.read_text(encoding="utf-8").splitlines(), start=1):
        if "CLAIM_1_" in line and "_CODE" in line:
            marker = line.split("CLAIM_1_", 1)[1].split("_CODE", 1)[0]
            markers[marker] = number
    return markers


def build_traceability(
    *, output_dir: Path, source_path: Path, events: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    markers = source_marker_lines(source_path)
    event_by_step: dict[str, list[int]] = defaultdict(list)
    for event in events:
        event_by_step[str(event["claim_step"])].append(int(event["seq"]))
    claim_text = {
        "A": "utrzymywanie wyniku i wykonywalnego relacyjnego predykatu klasy",
        "B": "zwrócenie wyniku i pominięcie wywołania nieprzezroczystego węzła",
        "C": "zaufana weryfikacja wykrywa nierównoważny wynik origin",
        "D": "wybór z trace najpóźniejszego bezpiecznego checkpointu przed węzłem",
        "E": "wiele prób kontrfaktycznych z podstawianiem surowych współrzędnych i suffix replay",
        "F": "synteza nowego wykonywalnego predykatu relacyjnego nieobecnego w metadata",
        "G": "modyfikacja wyłącznie lokalnej klasy związanej z niezgodnością",
        "H": "późniejsze sterowanie invoke/bypass; OOD do origin lub kwarantanny",
    }
    rows: list[dict[str, Any]] = []
    for letter in "ABCDEFGH":
        rows.append(
            {
                "claim_step": letter,
                "claim_requirement_pl": claim_text[letter],
                "source_file": source_path.name,
                "source_marker_line": markers.get(letter, ""),
                "runtime_event_sequences": ";".join(
                    map(str, event_by_step.get(f"CLAIM_1_{letter}", []))
                ),
                "runtime_evidence_file": "artifacts/claim_1_events.jsonl",
                "status": "PASS" if event_by_step.get(f"CLAIM_1_{letter}") else "FAIL",
            }
        )
    write_csv(
        output_dir / "CLAIM_1_TRACEABILITY.csv",
        rows,
        [
            "claim_step",
            "claim_requirement_pl",
            "source_file",
            "source_marker_line",
            "runtime_event_sequences",
            "runtime_evidence_file",
            "status",
        ],
    )
    return rows


def run(output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    artifacts = output_dir / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    db_path = artifacts / "r059_demo.sqlite"
    if db_path.exists():
        db_path.unlink()

    rng = random.Random(SEED)
    metrics = MetricsLedger()
    store = StateStore(db_path)
    client = JsonHttpClient(metrics)
    services = [
        start_service("normalize", service_normalize),
        start_service("context", service_context),
        start_service("prepare", service_prepare),
        start_service("opaque_origin", service_opaque_origin),
    ]
    endpoints = WorkflowEndpoints(
        normalize=services[0].url,
        context=services[1].url,
        prepare=services[2].url,
        origin=services[3].url,
    )
    workflow = Workflow(endpoints=endpoints, client=client, store=store)
    envelope = SupportEnvelope(
        node_version=NODE_VERSION,
        tenant_id=TENANT,
        execution_context=EXECUTION_CONTEXT,
        side_effect_signature=SIDE_EFFECT_SIGNATURE,
        numeric_ranges={"balance": (0, 200), "credit": (0, 100), "amount": (0, 200)},
    )
    registry = ClassRegistry(store=store, envelope=envelope)

    try:
        # Phase A: calibration and initial local quotient.
        calibration_requests = generate_calibration(rng)
        calibration_records: list[dict[str, Any]] = []
        calibration_execs: dict[str, dict[str, Any]] = {}
        for request in calibration_requests:
            execution = workflow.execute_full(request, mode="initial_calibration")
            calibration_execs[request["request_id"]] = execution
            calibration_records.append({"request": request, "result": execution["result"]})
        initial_relation = synthesize_initial_relation(calibration_records)
        if initial_relation != relation_spec(1, 0, 0):
            raise AssertionError(f"Unexpected initial relation: {initial_relation}")
        first_execution = calibration_execs["cal-donor-1"]
        allow_source_execution = calibration_execs["cal-allow-1"]
        allow_class, deny_class = install_initial_classes(
            store=store, registry=registry, initial_allow_relation=initial_relation,
            allow_source_execution=allow_source_execution,
            deny_source_execution=first_execution,
        )
        class_snapshot_initial = registry.snapshot()

        # Phase B: a request satisfies the broad DENY class; local result is
        # returned without the opaque origin in the primary path.
        mismatch_request = base_request(
            request_id="mismatch-vip-credit",
            balance=40,
            credit=25,
            amount=60,
            vip=True,
        )
        mismatch_outcome = execute_with_gateway(
            workflow=workflow,
            registry=registry,
            store=store,
            request=mismatch_request,
            mode="false_reuse_primary_path",
        )
        if not mismatch_outcome["bypassed"] or mismatch_outcome["result"] != "DENY":
            raise AssertionError("Expected local false reuse with origin bypass")

        # Phase C: trusted authoritative verification reveals ALLOW.
        verification = trusted_verify(
            workflow=workflow,
            store=store,
            prepared=mismatch_outcome["prepared"],
            reused_result=mismatch_outcome["result"],
        )
        if verification["equivalent"] or verification["origin_result"] != "ALLOW":
            raise AssertionError("Expected trusted mismatch")

        # Bridge: the actual E1 origin result supplied this cache entry, E2
        # reused it, and delta is now computed from their normalized states.
        paired_delta = derive_execution_pair_delta(
            first=first_execution, second=mismatch_outcome,
            cache_class=deny_class, verification=verification, store=store,
        )

        # Quarantine only the affected class during refinement; unaffected
        # classes continue to be eligible.
        registry.classes[deny_class.class_id].status = "QUARANTINED_REFINEMENT"
        registry.classes[deny_class.class_id].revision += 1
        registry.install(registry.classes[deny_class.class_id])

        # Phase D: select from E1's trace using the computed delta coordinates.
        selected = select_latest_safe_checkpoint(
            store=store,
            request_id=paired_delta["first_execution_id"],
            substituted_fields=set(paired_delta["differences"]),
        )
        checkpoint = selected["checkpoint"]
        if checkpoint["request_id"] != paired_delta["first_execution_id"]:
            raise AssertionError("The selected checkpoint must belong to E1")
        if checkpoint["checkpoint_id"] not in first_execution["checkpoint_ids"]:
            raise AssertionError("The selected checkpoint must come from the completed E1 execution")
        if checkpoint["state"]["request"] != paired_delta["first_request"]:
            raise AssertionError("The selected checkpoint must hold the compared E1 state")
        if checkpoint["stage_name"] != "pre_origin" or len(
            selected["selection"]["omitted_prior_network_stages"]
        ) < 1:
            raise AssertionError("Latest safe checkpoint did not omit prior stages")

        store.log_event("BRIDGE", "E1_checkpoint_selected_for_computed_delta", {
            "delta_id": paired_delta["delta_id"],
            "pair_event_sequence": paired_delta["pair_event_sequence"],
            "first_execution_id": paired_delta["first_execution_id"],
            "checkpoint_id": checkpoint["checkpoint_id"],
            "substituted_fields": sorted(paired_delta["differences"]),
            "selection": selected["selection"],
        })

        # Phases E/F: execute suffix probes and synthesize hidden relation.
        winner, probe_observations = synthesize_modified_relation(
            workflow=workflow,
            store=store,
            checkpoint_id=checkpoint["checkpoint_id"],
            mismatch_request=mismatch_request,
            paired_delta=paired_delta,
            exposed_metadata=mismatch_outcome["prepared"],
        )
        expected = Hypothesis("vip", 1, 1, 0)
        if winner != expected:
            raise AssertionError(f"Wrong synthesized relation: {winner}")

        # Phase G: replace only the affected class with refined children.
        local_refinement = refine_only_affected_class(
            store=store,
            registry=registry,
            affected_class_id=deny_class.class_id,
            winner=winner,
        )
        class_snapshot_refined = registry.snapshot()
        frozen_grid = exhaustive_guard_grid(registry)

        # Phase H: future traffic plus explicit OOD cases.
        future_requests = generate_holdout(rng, 2000)
        ood_requests = [
            base_request(
                request_id=f"ood-tenant-{i}",
                balance=40,
                credit=25,
                amount=60,
                vip=True,
                tenant_id="tenant-B",
            )
            for i in range(10)
        ] + [
            base_request(
                request_id=f"ood-version-{i}",
                balance=40,
                credit=25,
                amount=60,
                vip=True,
                node_version="policy-v2",
            )
            for i in range(10)
        ] + [
            base_request(
                request_id=f"ood-range-{i}",
                balance=40,
                credit=25,
                amount=250,
                vip=True,
            )
            for i in range(10)
        ]
        future = run_future_control(
            workflow=workflow,
            registry=registry,
            store=store,
            requests=future_requests,
            ood_requests=ood_requests,
        )

        events = store.export_events(artifacts / "claim_1_events.jsonl")
        bridge_events = [event for event in events if event["claim_step"] == "BRIDGE"]
        paired_applications = [event for event in bridge_events
            if event["event_type"] == "computed_delta_subset_applied_to_E1_checkpoint"]
        if len(paired_applications) != 4:
            raise AssertionError("Exactly four initial probes must use computed pair-delta subsets")
        if [event["payload"]["probe_id"] for event in paired_applications] != ["P01", "P02", "P03", "P04"]:
            raise AssertionError("Adaptive/validation probes must not be represented as paired subsets")
        traceability = build_traceability(
            output_dir=output_dir,
            source_path=Path(__file__),
            events=events,
        )
        if any(row["status"] != "PASS" for row in traceability):
            raise AssertionError("Not all claim steps have runtime evidence")

        # Export probes.
        write_csv(
            artifacts / "probe_results.csv",
            [
                {
                    **asdict(obs),
                    "source_map": canonical_json(obs.source_map),
                    "request": canonical_json(obs.request),
                    "changed_fields": ";".join(obs.changed_fields),
                }
                for obs in probe_observations
            ],
            [
                "probe_id",
                "kind",
                "source_map",
                "request",
                "changed_fields",
                "suffix_result",
                "full_result",
                "outputs_identical",
                "checkpoint_restore_ms",
                "suffix_total_ms",
                "full_total_ms",
                "candidates_before",
                "candidates_after",
            ],
        )

        write_csv(
            artifacts / "http_calls.csv",
            [asdict(row) for row in metrics.rows],
            [
                "seq",
                "mode",
                "service",
                "path",
                "request_bytes",
                "response_bytes",
                "elapsed_ms",
                "status",
            ],
        )
        aggregate_rows = metrics.aggregate()
        write_csv(
            artifacts / "http_call_summary.csv",
            aggregate_rows,
            [
                "mode",
                "service",
                "calls",
                "request_bytes",
                "response_bytes",
                "wall_ms_sum",
                "mean_ms",
                "median_ms",
                "p95_ms",
            ],
        )

        suffix_rows = [r for r in metrics.rows if r.mode == "counterfactual_suffix_probe"]
        full_rows = [r for r in metrics.rows if r.mode == "counterfactual_full_replay_baseline"]
        suffix_calls = len(suffix_rows)
        full_calls = len(full_rows)
        suffix_http_ms = sum(r.elapsed_ms for r in suffix_rows)
        full_http_ms = sum(r.elapsed_ms for r in full_rows)
        suffix_ms = sum(obs.suffix_total_ms for obs in probe_observations)
        full_ms = sum(obs.full_total_ms for obs in probe_observations)
        suffix_response_bytes = sum(r.response_bytes for r in suffix_rows)
        full_response_bytes = sum(r.response_bytes for r in full_rows)

        future_local = future["route_counts"].get("LOCAL_BYPASS", 0)
        future_origin_primary = sum(
            count
            for route, count in future["route_counts"].items()
            if route.startswith("ORIGIN_")
        )
        future_audits = future["route_counts"].get("AUDITS", 0)
        active_user_requests = len(future_requests) + len(ood_requests)
        active_origin_calls = future_origin_primary + future_audits
        active_upstream_calls = active_user_requests * 3
        active_total_network_calls = active_upstream_calls + active_origin_calls
        origin_every_request_total_network_calls = active_user_requests * 4

        results = {
            "status": "PASS_R059_UPRP_BRIDGE_R001_CONTROLLED_LOCAL_DEMONSTRATOR",
            "date": "2026-09-15",
            "variant": "R059_UPRP_BRIDGE_R001",
            "base_source_date": "2026-09-02",
            "bridge_dataflow": {
                "execution_pair_delta": paired_delta,
                "selected_checkpoint_source_execution_id": checkpoint["request_id"],
                "paired_subset_probe_ids": [event["payload"]["probe_id"] for event in paired_applications],
                "paired_subset_application_count": len(paired_applications),
                "adaptive_and_validation_are_separate_sources": True,
                "bridge_events": bridge_events,
                "assertions_passed": [
                    "cache value sourced from completed E1 origin",
                    "E1 and E2 satisfy initial class guard",
                    "E2 actually bypasses origin and reuses E1 value",
                    "verification result differs from reused E1 value",
                    "delta computed by comparison of E1 and E2 normalized requests",
                    "selected checkpoint belongs to E1 and contains the compared E1 state",
                    "four initial probes apply actual proper delta subsets to E1",
                    "unselected E1 coordinates preserved by paired application",
                    "all full and suffix origin requests identical",
                    "all full and suffix origin outputs identical",
                    "adaptive and validation probes not labelled as paired subsets",
                ],
                "boundary": "controlled deterministic local model; configured replay admissibility unchanged",
            },
            "seed": SEED,
            "architecture": {
                "actual_loopback_http_services": 4,
                "services": [service.name for service in services],
                "sqlite_checkpoint_and_class_store": str(db_path.name),
                "opaque_runtime_node": True,
                "artificial_sleep_used": False,
            },
            "claim_1_steps": {row["claim_step"]: row["status"] for row in traceability},
            "initial_compilation": {
                "calibration_requests": len(calibration_requests),
                "initial_exposed_runtime_dependencies": ["balance", "amount"],
                "initial_exposed_relation_dependencies": [],
                "initial_relation": initial_relation,
                "initial_classes": [allow_class.class_id, deny_class.class_id],
            },
            "verified_false_reuse": {
                "request": mismatch_request,
                "local_class_id": mismatch_outcome["route"]["class_id"],
                "local_result": mismatch_outcome["result"],
                "origin_result": verification["origin_result"],
                "primary_path_origin_calls": 0,
            },
            "checkpoint_selection": selected["selection"],
            "counterfactual_refinement": {
                "probe_count": len(probe_observations),
                "hybrid_probe_count": sum(obs.kind == "hybrid" for obs in probe_observations),
                "single_coordinate_probe_count": sum(
                    obs.kind == "single_coordinate" for obs in probe_observations
                ),
                "all_suffix_full_outputs_identical": all(
                    obs.outputs_identical for obs in probe_observations
                ),
                "synthesized_hypothesis": asdict(winner),
                "synthesized_expression": winner.expression(),
                "synthesized_predicate": winner.relation_spec(),
                "relation_absent_from_initial_execution_metadata": True,
                "raw_coordinates_in_relation": ["balance", "credit", "amount"],
            },
            "probe_resource_effect": {
                "same_probe_states": True,
                "full_replay_http_calls": full_calls,
                "suffix_replay_http_calls": suffix_calls,
                "http_call_reduction": 1 - suffix_calls / full_calls,
                "http_call_ratio": full_calls / suffix_calls,
                "full_replay_end_to_end_wall_ms": full_ms,
                "suffix_replay_end_to_end_wall_ms": suffix_ms,
                "end_to_end_wall_time_reduction": 1 - suffix_ms / full_ms if full_ms else 0.0,
                "full_replay_http_latency_sum_ms": full_http_ms,
                "suffix_replay_http_latency_sum_ms": suffix_http_ms,
                "full_response_bytes": full_response_bytes,
                "suffix_response_bytes": suffix_response_bytes,
                "response_byte_reduction": 1 - suffix_response_bytes / full_response_bytes
                if full_response_bytes
                else 0.0,
                "mean_checkpoint_restore_ms": statistics.fmean(
                    [obs.checkpoint_restore_ms for obs in probe_observations]
                ),
            },
            "local_refinement": local_refinement,
            "frozen_exhaustive_guard_grid": frozen_grid,
            "future_control": {
                **future,
                "active_user_requests": active_user_requests,
                "local_bypasses": future_local,
                "primary_origin_calls": future_origin_primary,
                "sampled_audit_origin_calls": future_audits,
                "origin_calls_including_audits": active_origin_calls,
                "origin_call_reduction_vs_origin_every_request": 1
                - active_origin_calls / active_user_requests,
                "total_network_calls_including_upstream_and_audits": active_total_network_calls,
                "origin_every_request_total_network_calls": origin_every_request_total_network_calls,
                "total_network_call_reduction_vs_origin_every_request": 1
                - active_total_network_calls / origin_every_request_total_network_calls,
            },
            "class_registry_initial": class_snapshot_initial,
            "class_registry_refined": class_snapshot_refined,
            "boundaries": [
                "controlled synthetic deterministic policy",
                "loopback HTTP rather than external paid provider",
                "offline ground truth is available only to evaluation harness",
                "zero errors on finite holdout is not a production safety guarantee",
                "does not establish novelty, inventive step, enablement sufficiency, or patent grantability",
            ],
        }
        (artifacts / "R059_results.json").write_text(
            json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (artifacts / "class_registry_initial.json").write_text(
            json.dumps(class_snapshot_initial, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (artifacts / "class_registry_refined.json").write_text(
            json.dumps(class_snapshot_refined, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (artifacts / "selected_checkpoint.json").write_text(
            json.dumps(selected, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        return results
    finally:
        client.close()
        for service in services:
            service.close()
        store.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Directory containing the source and artifacts subdirectory.",
    )
    args = parser.parse_args()
    results = run(args.output_dir.resolve())
    summary = {
        "status": results["status"],
        "claim_1_steps": results["claim_1_steps"],
        "synthesized_expression": results["counterfactual_refinement"]["synthesized_expression"],
        "probe_count": results["counterfactual_refinement"]["probe_count"],
        "probe_http_call_reduction": results["probe_resource_effect"]["http_call_reduction"],
        "future_local_bypasses": results["future_control"]["local_bypasses"],
        "future_false_local": results["future_control"]["offline_false_local_decisions"],
        "future_origin_call_reduction": results["future_control"][
            "origin_call_reduction_vs_origin_every_request"
        ],
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
