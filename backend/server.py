"""Sentinel AI HTTP Server: REST API, SSE Real-Time Telemetry, SQLite Persistence, and SPA Hosting."""

from __future__ import annotations

from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse
import uuid

from backend.agents.gemini_runtime import GeminiAgentClient
from backend.agents.orchestrator import DynamicAgentOrchestrator
from backend.agents.registry import list_agent_specs
from backend.graph_engine import TemporalGraphEngine
from backend.models import AuditEvent, BlindTransactionEvent, FraudCase, TimelineStep
from backend.privacy_gateway import SovereignPrivacyGateway
from backend.simulator import ConsortiumSimulator


ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
DATA_DIR = ROOT_DIR / "data"


class SentinelRuntime:
    """Central runtime wiring Sovereign Vaults, Graph Engine, Simulator, and Gemini 6-Agent Swarm."""

    def __init__(
        self,
        step_delay_sec: float = 0.15,
        seed_initial_case: bool = False,
        db_path: Path | None = None,
    ) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path or (DATA_DIR / "sentinel.db")
        self._init_db()

        self._lock = threading.RLock()
        self._sse_clients: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
        self._cases: list[FraudCase] = []
        self._active_investigations: dict[str, dict[str, Any]] = {}
        self._timeline_steps: list[TimelineStep] = []
        self._blackboards: dict[str, dict[str, Any]] = {}
        self._active_ring_id: str | None = None

        self._load_persisted_cases()

        self.gateway = SovereignPrivacyGateway()
        self.graph = TemporalGraphEngine()
        self.gemini = GeminiAgentClient()
        self.orchestrator = DynamicAgentOrchestrator(
            graph_engine=self.graph,
            gemini_client=self.gemini,
            on_timeline_step=self._handle_timeline_step,
            on_case_updated=self._handle_case_updated,
            on_blackboard_updated=self._handle_blackboard_updated,
            on_investigation_started=self._handle_investigation_started,
            on_debate_progress=self._handle_debate_progress,
            on_confidence_updated=self._handle_confidence_updated,
            on_orchestrator_verdict=self._handle_orchestrator_verdict,
            step_delay_sec=step_delay_sec,
        )
        self.simulator = ConsortiumSimulator(
            gateway=self.gateway,
            on_event=self._handle_transaction,
        )
        self._hydrate_persisted_graphs()
        self.simulator.start()

        if seed_initial_case and self.gemini.status()["configured"]:
            threading.Thread(target=self._seed_demo_case, daemon=True).start()

    def _hydrate_persisted_graphs(self) -> None:
        """Re-hydrates TemporalGraphEngine from persisted case STR annexes on restart without re-triggering."""
        with self._lock:
            for case in self._cases:
                annex = (case.str_report or {}).get("transaction_annex") or []
                if not annex or not case.ring_id:
                    continue
                self.graph._investigated_rings.add(case.ring_id)
                tag = "SMURFING" if "SMU" in case.ring_id else ("SYNTHETIC_RING" if "SYN" in case.ring_id else "LAYERING")
                for hop in annex:
                    ev = BlindTransactionEvent(
                        tx_token=hop["tx_token"],
                        src_acct_token=hop["src_acct_token"],
                        dst_acct_token=hop["dst_acct_token"],
                        src_bank_id=hop["src_bank"],
                        dst_bank_id=hop["dst_bank"],
                        rail=hop["rail"],
                        amount_inr=float(hop["amount_inr"]),
                        timestamp_ms=int(hop["timestamp_ms"]),
                        device_token=f"bt_dev_persisted_{case.ring_id[-4:]}",
                        pan_token=f"bt_pan_persisted_{case.ring_id[-4:]}",
                        ip_subnet_hash="bt_ip_persisted",
                        src_account_age_days=14,
                        dst_account_age_days=18,
                        src_dormant_days=0,
                        dst_dormant_days=0,
                        src_kyc_tier="MIN_KYC",
                        dst_kyc_tier="EKYC_OTP",
                        is_merchant_mcc=False,
                        scenario_tag=tag,
                        ring_id=case.ring_id,
                    )
                    self.graph.ingest(ev)

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    ring_id TEXT,
                    typology TEXT,
                    status TEXT,
                    queue TEXT DEFAULT 'ACTIVE',
                    assigned_analyst TEXT DEFAULT 'Unassigned',
                    priority TEXT DEFAULT 'P2_HIGH',
                    severity TEXT DEFAULT 'HIGH',
                    confidence_score REAL,
                    payload_json TEXT,
                    updated_at_ms INTEGER
                )
                """
            )
            # Safe schema migration for existing DB files
            existing_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(cases)").fetchall()
            }
            for col, ddl in (
                ("queue", "TEXT DEFAULT 'ACTIVE'"),
                ("assigned_analyst", "TEXT DEFAULT 'Unassigned'"),
                ("priority", "TEXT DEFAULT 'P2_HIGH'"),
                ("severity", "TEXT DEFAULT 'HIGH'"),
            ):
                if col not in existing_cols:
                    conn.execute(f"ALTER TABLE cases ADD COLUMN {col} {ddl}")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    audit_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    timestamp_ms INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    from_status TEXT,
                    to_status TEXT,
                    notes TEXT,
                    metadata_json TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _load_persisted_cases(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT payload_json FROM cases ORDER BY updated_at_ms DESC"
            ).fetchall()
            for (payload_json,) in rows:
                try:
                    case = FraudCase.from_dict(json.loads(payload_json))
                    self._cases.append(case)
                    if case.blackboard:
                        self._blackboards[case.investigation_id] = case.blackboard
                    self._timeline_steps.extend(case.timeline_steps)
                except Exception:
                    continue
            if self._cases:
                self._active_ring_id = self._cases[0].ring_id
            if len(self._timeline_steps) > 400:
                self._timeline_steps = self._timeline_steps[-400:]
        finally:
            conn.close()

    def _persist_audit_event(self, ev: AuditEvent) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO audit_events
                (audit_id, case_id, timestamp_ms, actor, action, from_status, to_status, notes, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.audit_id,
                    ev.case_id,
                    ev.timestamp_ms,
                    ev.actor,
                    ev.action,
                    ev.from_status,
                    ev.to_status,
                    ev.notes,
                    json.dumps(ev.metadata),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _persist_case(self, case: FraudCase) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO cases
                (case_id, ring_id, typology, status, queue, assigned_analyst, priority, severity, confidence_score, payload_json, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.case_id,
                    case.ring_id,
                    case.typology,
                    case.status,
                    case.queue,
                    case.assigned_analyst,
                    case.priority,
                    case.severity,
                    case.confidence.final_score,
                    json.dumps(case.to_dict()),
                    case.updated_at_ms,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        for ev in case.audit_trail:
            self._persist_audit_event(ev)

    def _seed_demo_case(self) -> None:
        time.sleep(0.5)
        self.simulator.inject_attack("LAYERING")

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=300)
        with self._lock:
            self._sse_clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            if q in self._sse_clients:
                self._sse_clients.remove(q)

    def _broadcast(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._lock:
            dead: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
            for q in self._sse_clients:
                try:
                    q.put_nowait((event_name, payload))
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._sse_clients.remove(q)

    def _handle_transaction(self, event: BlindTransactionEvent) -> None:
        trigger = self.graph.ingest(event)
        if event.ring_id:
            with self._lock:
                self._active_ring_id = event.ring_id
        self._broadcast("transaction", event.to_dict())
        if trigger:
            threading.Thread(
                target=self.orchestrator.investigate_ring,
                args=(trigger,),
                daemon=True,
            ).start()

    def _handle_investigation_started(self, payload: dict[str, Any]) -> None:
        with self._lock:
            cid = payload["case_id"]
            banks = payload.get("involved_banks", [])
            conf = payload.get("confidence") or {"final_score": 0.0, "tier": "LOW", "formula": "Calculating…", "factors": []}
            tier = conf.get("tier", "ELEVATED")
            priority = (
                "P1_CRITICAL" if tier == "CRITICAL" else ("P2_HIGH" if tier == "HIGH" else "P3_MEDIUM")
            )
            now_ms = int(payload.get("timestamp_ms") or time.time() * 1000)
            self._active_investigations[cid] = {
                "case_id": cid,
                "investigation_id": payload["investigation_id"],
                "ring_id": payload["ring_id"],
                "typology": payload.get("typology") or f"{payload.get('scenario_tag', 'ANOMALY')}_INVESTIGATING",
                "status": "INVESTIGATING",
                "queue": "ACTIVE",
                "assigned_analyst": "Unassigned",
                "priority": priority,
                "severity": tier,
                "recommended_action": payload.get("recommended_action") or "SWARM_INVESTIGATING",
                "confidence": conf,
                "total_exposure_inr": float(payload.get("total_exposure_inr", 0.0)),
                "involved_banks": banks,
                "suspect_account_tokens": payload.get("suspect_account_tokens", []),
                "suspect_tx_tokens": payload.get("suspect_tx_tokens", []),
                "bank_hold_status": {b: "INVESTIGATING" for b in banks},
                "created_at_ms": now_ms,
                "updated_at_ms": now_ms,
                "summary": payload.get("summary") or f"Investigating {payload.get('dominant_signal', '')}…",
                "timeline_steps": [],
                "blackboard": {},
                "debate_session": {"submissions": [], "orchestrator_verdict": {"collected_responses": {}}},
                "str_report": payload.get("str_report") or {},
                "audit_trail": [],
            }
            self._active_ring_id = payload["ring_id"]
        self._broadcast("investigation_started", payload)

    def _handle_debate_progress(self, payload: dict[str, Any]) -> None:
        with self._lock:
            active = self._active_investigations.get(payload.get("case_id", ""))
            if active:
                ds = active.setdefault("debate_session", {"submissions": [], "orchestrator_verdict": {"collected_responses": {}}})
                sub = payload.get("submission")
                if sub:
                    ds.setdefault("submissions", []).append(sub)
                    if sub.get("agent_id") and sub.get("agent_id") != "AGENT_ORCH":
                        ds.setdefault("orchestrator_verdict", {}).setdefault("collected_responses", {})[sub["agent_id"]] = sub
        self._broadcast("debate_progress", payload)

    def _handle_confidence_updated(self, payload: dict[str, Any]) -> None:
        with self._lock:
            cid = payload.get("case_id", "")
            active = self._active_investigations.get(cid)
            if active and payload.get("confidence_breakdown"):
                active["confidence"] = payload["confidence_breakdown"]
                active["severity"] = payload["confidence_breakdown"].get("tier", active["severity"])
        self._broadcast("confidence_updated", payload)

    def _handle_orchestrator_verdict(self, payload: dict[str, Any]) -> None:
        with self._lock:
            active = self._active_investigations.get(payload.get("case_id", ""))
            if active and payload.get("verdict"):
                active.setdefault("debate_session", {})["orchestrator_verdict"] = payload["verdict"]
        self._broadcast("orchestrator_verdict", payload)

    def _handle_timeline_step(self, step: TimelineStep) -> None:
        step_dict = step.to_dict()
        with self._lock:
            self._timeline_steps.append(step)
            if len(self._timeline_steps) > 400:
                self._timeline_steps = self._timeline_steps[-400:]
            for active in self._active_investigations.values():
                if active.get("investigation_id") == step.investigation_id:
                    active.setdefault("timeline_steps", []).append(step_dict)
                    break
        self._broadcast("timeline_step", step_dict)

    def _handle_blackboard_updated(self, bb_dict: dict[str, Any]) -> None:
        with self._lock:
            self._blackboards[bb_dict["investigation_id"]] = bb_dict
            for active in self._active_investigations.values():
                if active.get("investigation_id") == bb_dict["investigation_id"]:
                    active["blackboard"] = bb_dict
                    break
        self._broadcast("blackboard_updated", bb_dict)

    def _handle_case_updated(self, case: FraudCase) -> None:
        with self._lock:
            self._active_investigations.pop(case.case_id, None)
            self._persist_case(case)
            idx = next((i for i, c in enumerate(self._cases) if c.case_id == case.case_id), None)
            if idx is None:
                self._cases.insert(0, case)
            else:
                self._cases[idx] = case
            self._active_ring_id = case.ring_id
            if case.blackboard:
                self._blackboards[case.investigation_id] = case.blackboard
        self._broadcast("case_updated", case.to_dict())

    def apply_case_action(
        self,
        case_id: str,
        action: str,
        *,
        actor: str = "Fraud Analyst",
        notes: str = "",
        assigned_analyst: str | None = None,
        priority: str | None = None,
        severity: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            target = next((c for c in self._cases if c.case_id == case_id), None)
            if not target:
                return None
            now_ms = int(time.time() * 1000)
            prev_status = target.status
            act = action.upper()
            meta: dict[str, Any] = {}

            if act in ("FREEZE_RECOMMENDED", "APPROVE_HOLD"):
                target.status = "FREEZE_RECOMMENDED"
                target.queue = "ACTIVE"
                target.bank_hold_status = {b: "PND_HOLD_ACTIVE" for b in target.involved_banks}
            elif act == "ESCALATE":
                target.status = "ESCALATED"
                target.queue = "ESCALATED"
                target.priority = "P1_CRITICAL"
                target.severity = "CRITICAL"
            elif act in ("MARK_FALSE_POSITIVE", "DISMISS"):
                target.status = "FALSE_POSITIVE"
                target.queue = "DISMISSED"
                target.bank_hold_status = {b: "RELEASED" for b in target.involved_banks}
            elif act == "REQUEST_MORE_EVIDENCE":
                target.status = "NEEDS_EVIDENCE"
                target.queue = "ACTIVE"
            elif act == "CLOSE_INVESTIGATION":
                target.status = "CLOSED"
                target.queue = "COMPLETED"
            elif act == "FILE_STR":
                target.status = "STR_FILED"
                target.queue = "COMPLETED"
                target.bank_hold_status = {b: "PND_HOLD_AND_STR_FILED" for b in target.involved_banks}
            elif act == "UPDATE_METADATA":
                if assigned_analyst is not None:
                    meta["assigned_analyst"] = assigned_analyst
                    target.assigned_analyst = assigned_analyst.strip() or "Unassigned"
                if priority is not None:
                    meta["priority"] = priority
                    target.priority = priority
                if severity is not None:
                    meta["severity"] = severity
                    target.severity = severity
            else:
                raise ValueError(f"Unsupported case action: {action}")

            audit_ev = AuditEvent(
                audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
                case_id=case_id,
                timestamp_ms=now_ms,
                actor=actor,
                action=act,
                from_status=prev_status,
                to_status=target.status,
                notes=notes or f"Analyst executed {act} ({prev_status} → {target.status}).",
                metadata=meta,
            )
            target.audit_trail.append(audit_ev)
            target.updated_at_ms = now_ms
            self._persist_case(target)
            payload = target.to_dict()
            audit_payload = audit_ev.to_dict()
        self._broadcast("audit_event", audit_payload)
        self._broadcast("case_updated", payload)
        return payload

    def get_case_audit(self, case_id: str) -> list[dict[str, Any]]:
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                """
                SELECT audit_id, case_id, timestamp_ms, actor, action, from_status, to_status, notes, metadata_json
                FROM audit_events WHERE case_id = ? ORDER BY timestamp_ms ASC
                """,
                (case_id,),
            ).fetchall()
            return [
                {
                    "audit_id": r[0],
                    "case_id": r[1],
                    "timestamp_ms": r[2],
                    "actor": r[3],
                    "action": r[4],
                    "from_status": r[5],
                    "to_status": r[6],
                    "notes": r[7],
                    "metadata": json.loads(r[8] or "{}"),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def get_node_agent_explanation(self, acct_token: str, ring_id: str | None) -> dict[str, Any]:
        """Collects grounded agent explanations & citations for a clicked graph node."""
        with self._lock:
            matching_case = next(
                (c for c in self._cases if (ring_id and c.ring_id == ring_id) or acct_token in c.suspect_account_tokens),
                None,
            )
            if not matching_case:
                return {
                    "available": False,
                    "status": "NO_INVESTIGATION_YET",
                    "summary": "No multi-agent investigation has analyzed this node yet. Inject an attack or configure Gemini API key to run live agent reasoning.",
                    "steps": [],
                }
            relevant_steps = [
                {
                    "agent_name": s.agent_name,
                    "step_type": s.step_type,
                    "title": s.title,
                    "reasoning": s.reasoning,
                    "confidence_score": s.confidence_score,
                }
                for s in matching_case.timeline_steps
                if s.step_type in ("AGENT_THOUGHT", "CONFIDENCE_CALC", "CHALLENGE", "REBUTTAL", "ACTION_GATE", "GEMINI_ERROR")
                and (
                    acct_token in s.reasoning
                    or any(c.ref_id == acct_token for c in s.citations)
                    or s.agent_id in ("AGENT_XAI", "AGENT_RISK", "AGENT_GRAPH", "AGENT_ID", "AGENT_TX")
                )
            ]
            return {
                "available": matching_case.status not in ("GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR"),
                "case_id": matching_case.case_id,
                "status": matching_case.status,
                "typology": matching_case.typology,
                "confidence_score": matching_case.confidence.final_score,
                "summary": matching_case.summary,
                "steps": relevant_steps[-5:],
            }

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            active_list = list(reversed(list(self._active_investigations.values())))
            persisted_ids = {c.case_id for c in self._cases}
            cases_out = [c for c in active_list if c["case_id"] not in persisted_ids] + [c.to_dict() for c in self._cases]
            steps_out = [s.to_dict() for s in self._timeline_steps[-100:]]
            ring_id = self._active_ring_id or (cases_out[0]["ring_id"] if cases_out else None)
            latest_bb = None
            active_bbs = [bb for bb in self._blackboards.values() if bb.get("status") == "ACTIVE"]
            if active_bbs:
                latest_bb = active_bbs[-1]
            elif cases_out:
                latest_bb = cases_out[0].get("blackboard")
            elif self._blackboards:
                latest_bb = list(self._blackboards.values())[-1]

        graph_stats = self.graph.summary_stats()
        protected_inr = sum(
            c["total_exposure_inr"]
            for c in cases_out
            if c["status"] not in ("FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR")
        )
        active_rings = sum(
            1
            for c in cases_out
            if c["status"] not in ("FALSE_POSITIVE", "CLOSED_FALSE_POSITIVE", "GEMINI_CONFIG_REQUIRED", "GEMINI_RUNTIME_ERROR")
        )

        return {
            "stats": {
                **graph_stats,
                "active_rings": active_rings,
                "funds_protected_inr": round(protected_inr, 2),
                "mean_detect_time_sec": 3.4,
                "pii_exposed_fields": 0,
            },
            "gemini": self.gemini.status(),
            "banks": self.gateway.vault_summary(),
            "simulator": self.simulator.status(),
            "recent_transactions": self.graph.get_recent_events(limit=60),
            "cases": cases_out,
            "timeline_steps": steps_out,
            "active_blackboard": latest_bb,
            "active_graph": self.graph.get_ring_subgraph(ring_id),
            "agent_specs": list_agent_specs(),
        }


def make_handler(runtime: SentinelRuntime):
    class SentinelHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json({"status": "ok", "service": "sentinel-ai", "gemini": runtime.gemini.status()})
                return

            if path == "/api/config/gemini":
                self._send_json(runtime.gemini.status())
                return

            if path == "/api/state":
                self._send_json(runtime.get_snapshot())
                return

            if path == "/api/agents":
                self._send_json({"agents": list_agent_specs()})
                return

            if path == "/api/cases":
                self._send_json({"cases": runtime.get_snapshot()["cases"]})
                return

            if path.startswith("/api/cases/") and path.endswith("/audit"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    self._send_json({"case_id": parts[2], "audit_trail": runtime.get_case_audit(parts[2])})
                    return

            if path.startswith("/api/cases/") and len(path.strip("/").split("/")) == 3:
                case_id = path.strip("/").split("/")[2]
                found = next((c for c in runtime.get_snapshot()["cases"] if c["case_id"] == case_id), None)
                if not found:
                    self._send_json({"error": "Case not found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(found)
                return

            if path == "/api/blackboard":
                qs = parse_qs(parsed.query)
                inv_id = qs.get("investigation_id", [None])[0]
                with runtime._lock:
                    if inv_id and inv_id in runtime._blackboards:
                        bb = runtime._blackboards[inv_id]
                    elif runtime._blackboards:
                        bb = list(runtime._blackboards.values())[-1]
                    else:
                        bb = None
                self._send_json({"blackboard": bb})
                return

            if path == "/api/graph":
                qs = parse_qs(parsed.query)
                ring_id = qs.get("ring_id", [None])[0]
                self._send_json(runtime.graph.get_ring_subgraph(ring_id))
                return

            if path == "/api/graph/node":
                qs = parse_qs(parsed.query)
                acct_token = qs.get("acct_token", [""])[0]
                ring_id = qs.get("ring_id", [None])[0]
                details = runtime.graph.get_node_details(acct_token, ring_id)
                target_ring = details.get("ring_id") or ring_id
                agent_exp = runtime.get_node_agent_explanation(acct_token, target_ring)
                details["agent_explanation"] = agent_exp
                self._send_json(details)
                return

            if path == "/api/stream":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = runtime.subscribe()
                try:
                    init_msg = f"event: sim_status\ndata: {json.dumps(runtime.simulator.status())}\n\n"
                    self.wfile.write(init_msg.encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            ev_name, payload = q.get(timeout=12.0)
                            msg = f"event: {ev_name}\ndata: {json.dumps(payload)}\n\n"
                            self.wfile.write(msg.encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    runtime.unsubscribe(q)
                return

            if path == "/" or not (FRONTEND_DIR / path.lstrip("/")).exists():
                self.path = "/index.html"
            super().do_GET()

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON body"}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/config/gemini":
                api_key = str(body.get("api_key", "")).strip()
                model = str(body.get("model", "")).strip() or None
                if not api_key:
                    self._send_json({"error": "api_key is required"}, HTTPStatus.BAD_REQUEST)
                    return
                st = runtime.gemini.set_config(api_key=api_key, model=model)
                runtime._broadcast("gemini_status", st)
                self._send_json(st)
                return

            if path == "/api/sim/normal":
                st = runtime.simulator.set_normal_traffic()
                runtime._broadcast("sim_status", st)
                self._send_json(st)
                return

            if path == "/api/sim/pause":
                st = runtime.simulator.toggle_pause(body.get("pause"))
                runtime._broadcast("sim_status", st)
                self._send_json(st)
                return

            if path == "/api/sim/attack":
                attack_type = body.get("attack_type", "LAYERING")
                try:
                    res = runtime.simulator.inject_attack(attack_type)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                    return
                runtime._broadcast("attack_injected", {**res, "timestamp_ms": int(time.time() * 1000)})
                runtime._broadcast("sim_status", runtime.simulator.status())
                self._send_json(res)
                return

            if path == "/api/sim/replay":
                res = runtime.simulator.replay_last_attack()
                runtime._broadcast("attack_injected", {**res, "replayed": True, "timestamp_ms": int(time.time() * 1000)})
                runtime._broadcast("sim_status", runtime.simulator.status())
                self._send_json(res)
                return

            if path == "/api/privacy/unmask":
                acct_token = body.get("acct_token", "")
                req_bank = body.get("requesting_bank_id")
                res = runtime.gateway.authorized_local_unmask(acct_token, req_bank)
                self._send_json(res)
                return

            if path.startswith("/api/cases/") and path.endswith("/action"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    case_id = parts[2]
                    action = body.get("action", "")
                    try:
                        updated = runtime.apply_case_action(
                            case_id,
                            action,
                            actor=str(body.get("actor") or "Fraud Analyst"),
                            notes=str(body.get("notes") or ""),
                            assigned_analyst=body.get("assigned_analyst"),
                            priority=body.get("priority"),
                            severity=body.get("severity"),
                        )
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                        return
                    if not updated:
                        self._send_json({"error": "Case not found"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json(updated)
                    return

            self._send_json({"error": "Endpoint not found"}, HTTPStatus.NOT_FOUND)

    return SentinelHandler


def run_server(host: str = "0.0.0.0", port: int = 8080) -> None:
    runtime = SentinelRuntime()
    server = ThreadingHTTPServer((host, port), make_handler(runtime))
    print(f"Sentinel AI Command Center listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.simulator.stop()
        server.server_close()


if __name__ == "__main__":
    port_env = int(os.getenv("PORT", os.getenv("SENTINEL_PORT", "8080")))
    run_server(port=port_env)
