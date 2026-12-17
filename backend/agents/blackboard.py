"""Shared Investigation Blackboard for Multi-Agent Communication & Evidence Grounding."""

from __future__ import annotations

import threading
import time
import uuid
from typing import TYPE_CHECKING, Any

from backend.models import BlackboardMessage, EvidenceCitation

if TYPE_CHECKING:
    from backend.graph_engine import TemporalGraphEngine


class InvestigationBlackboard:
    """Thread-safe shared workspace where all 6 agents read/write structured findings & messages."""

    def __init__(
        self,
        *,
        investigation_id: str,
        ring_id: str,
        dominant_signal: str,
        trigger_tx_token: str,
        forensics: dict[str, Any],
        graph_engine: TemporalGraphEngine | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.investigation_id = investigation_id
        self.ring_id = ring_id
        self.dominant_signal = dominant_signal
        self.trigger_tx_token = trigger_tx_token
        self.forensics = forensics
        self.graph_engine = graph_engine
        self.created_at_ms = int(time.time() * 1000)
        self.status = "ACTIVE"

        self.agent_outputs: dict[str, dict[str, Any]] = {}
        self.tool_observations: list[dict[str, Any]] = []
        self.messages: list[BlackboardMessage] = []
        self.planner_history: list[dict[str, Any]] = []
        self.uncertainty_flags: list[str] = []
        self.open_challenges: list[dict[str, Any]] = []
        self.resolved_challenges: list[dict[str, Any]] = []
        self.confidence_breakdown: dict[str, Any] | None = None
        self.debate_session: dict[str, Any] | None = None

        # Canonical registry of valid verifiable evidence references inside this ring
        self.valid_refs: dict[str, EvidenceCitation] = self._build_valid_evidence_index()

    def _build_valid_evidence_index(self) -> dict[str, EvidenceCitation]:
        refs: dict[str, EvidenceCitation] = {}
        edges = self.forensics.get("edges", [])

        for e in edges:
            tx_tok = e["tx_token"]
            refs[tx_tok] = EvidenceCitation(
                type="tx_token",
                ref_id=tx_tok,
                label=f"{e['rail']} Transfer",
                value=f"₹{e['amount_inr']:,.0f} ({e['src_bank_id']}→{e['dst_bank_id']})",
            )
            for acct_tok, bank_id, age in (
                (e["src_acct_token"], e["src_bank_id"], e["src_account_age_days"]),
                (e["dst_acct_token"], e["dst_bank_id"], e["dst_account_age_days"]),
            ):
                if acct_tok not in refs:
                    refs[acct_tok] = EvidenceCitation(
                        type="acct_token",
                        ref_id=acct_tok,
                        label=f"Account @ {bank_id}",
                        value=f"Age {age}d",
                    )
            dev_tok = e.get("device_token", "")
            if dev_tok and dev_tok not in refs:
                refs[dev_tok] = EvidenceCitation(
                    type="device_token",
                    ref_id=dev_tok,
                    label="Blind Device Token",
                    value=f"Observed on {e['src_bank_id']}",
                )
            pan_tok = e.get("pan_token", "")
            if pan_tok and pan_tok not in refs:
                refs[pan_tok] = EvidenceCitation(
                    type="pan_token",
                    ref_id=pan_tok,
                    label="Blind PAN Token",
                    value=f"Observed on {e['src_bank_id']}",
                )

        for d in self.forensics.get("shared_devices", []):
            refs[d["device_token"]] = EvidenceCitation(
                type="device_token",
                ref_id=d["device_token"],
                label=f"Device Collision ({len(d['banks'])} banks)",
                value=f"{d['collision_count']} accounts across {', '.join(d['banks'])}",
            )

        metric_entries = [
            (
                f"metric_trigger_{self.ring_id}",
                "Pre-Screener Trigger",
                f"{self.dominant_signal} ({self.forensics.get('bank_count', 1)} banks, {self.forensics.get('edge_count', 0)} edges)",
            ),
            (
                f"metric_velocity_{self.ring_id}",
                "Pass-Through Velocity",
                f"avg_pass_through={self.forensics.get('avg_pass_through_pct', 0)}%, min_dwell={self.forensics.get('min_hop_latency_sec', 0)}s",
            ),
            (
                f"metric_banks_{self.ring_id}",
                "Cross-Bank Dispersion",
                f"{self.forensics.get('bank_count', 1)} banks / {self.forensics.get('cross_bank_edges', 0)} cross-bank bridges",
            ),
            (
                f"metric_degree_{self.ring_id}",
                "Fan-In / Fan-Out Degree",
                f"fan_in={self.forensics.get('fan_in_max', 0)}, fan_out={self.forensics.get('fan_out_max', 0)}, duration={self.forensics.get('ring_duration_sec', 0)}s",
            ),
            (
                f"metric_structuring_{self.ring_id}",
                "Structuring & MCC Audit",
                f"sub_50k_txs={self.forensics.get('smurf_tx_count', 0)}, merchant_mcc={self.forensics.get('merchant_mcc_count', 0)}",
            ),
            (
                f"metric_centrality_{self.ring_id}",
                "Graph Centrality Metric",
                "Deterministic Brandes betweenness & degree centrality",
            ),
            (
                f"metric_cycles_{self.ring_id}",
                "Cycle Detection Metric",
                "Deterministic DFS directed cycle check",
            ),
        ]
        for ref_id, label, val in metric_entries:
            refs[ref_id] = EvidenceCitation(
                type="graph_metric",
                ref_id=ref_id,
                label=label,
                value=val,
            )

        return refs

    def post_message(
        self,
        *,
        from_agent: str,
        to_agent: str,
        message_type: str,
        summary: str,
        structured_payload: dict[str, Any] | None = None,
        evidence_references: list[EvidenceCitation] | None = None,
    ) -> BlackboardMessage:
        with self._lock:
            msg = BlackboardMessage(
                message_id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
                timestamp_ms=int(time.time() * 1000),
                from_agent=from_agent,
                to_agent=to_agent,
                message_type=message_type,
                summary=summary,
                structured_payload=structured_payload or {},
                evidence_references=evidence_references or [],
            )
            self.messages.append(msg)
            return msg

    def record_tool_observation(self, agent_id: str, tool_name: str, result: dict[str, Any]) -> None:
        with self._lock:
            self.tool_observations.append(
                {
                    "agent_id": agent_id,
                    "tool_name": tool_name,
                    "timestamp_ms": int(time.time() * 1000),
                    "result": result,
                }
            )

    def record_agent_output(self, agent_id: str, output: dict[str, Any]) -> None:
        with self._lock:
            self.agent_outputs[agent_id] = output

    def add_challenge(self, from_agent: str, target_agent: str, query: str) -> None:
        with self._lock:
            self.open_challenges.append(
                {
                    "from_agent": from_agent,
                    "target_agent": target_agent,
                    "query": query,
                    "status": "OPEN",
                }
            )
            if query not in self.uncertainty_flags:
                self.uncertainty_flags.append(query)

    def resolve_challenges_for(self, target_agent: str, resolution: str) -> None:
        with self._lock:
            remaining = []
            for ch in self.open_challenges:
                if ch["target_agent"] == target_agent:
                    ch["status"] = "RESOLVED"
                    ch["resolution"] = resolution
                    self.resolved_challenges.append(ch)
                else:
                    remaining.append(ch)
            self.open_challenges = remaining

    def verify_evidence_references(self, raw_refs: list[dict[str, Any]] | None) -> list[EvidenceCitation]:
        """Grounds agent-emitted evidence references strictly against canonical Blackboard tokens/metrics."""
        grounded: list[EvidenceCitation] = []
        seen: set[str] = set()
        for item in raw_refs or []:
            ref_id = str(item.get("ref_id", "")).strip()
            if ref_id in self.valid_refs and ref_id not in seen:
                canon = self.valid_refs[ref_id]
                grounded.append(
                    EvidenceCitation(
                        type=canon.type,
                        ref_id=canon.ref_id,
                        label=str(item.get("label") or canon.label),
                        value=str(item.get("value") or canon.value),
                    )
                )
                seen.add(ref_id)

        if not grounded and self.graph_engine is not None:
            with self._lock:
                self.forensics = self.graph_engine.compute_ring_forensics(self.ring_id)
                self.valid_refs = self._build_valid_evidence_index()
            for item in raw_refs or []:
                ref_id = str(item.get("ref_id", "")).strip()
                if ref_id in self.valid_refs and ref_id not in seen:
                    canon = self.valid_refs[ref_id]
                    grounded.append(
                        EvidenceCitation(
                            type=canon.type,
                            ref_id=canon.ref_id,
                            label=str(item.get("label") or canon.label),
                            value=str(item.get("value") or canon.value),
                        )
                    )
                    seen.add(ref_id)

        if not grounded:
            raise ValueError("Agent output failed evidence grounding: at least 1 valid Blackboard ref_id is required.")
        return grounded

    def available_evidence_catalog(self) -> list[dict[str, str]]:
        """Compact catalog of valid ref_ids agents may cite (prioritizing metrics and collisions)."""
        with self._lock:
            metrics_first = [c for c in self.valid_refs.values() if c.type == "graph_metric" or "Collision" in c.label]
            others = [c for c in self.valid_refs.values() if c.type != "graph_metric" and "Collision" not in c.label]
            return [c.to_dict() for c in (metrics_first + others)[:40]]

    def to_prompt_context(self) -> dict[str, Any]:
        """Structured Blackboard snapshot fed to Gemini (withholds raw metrics so tools must be called)."""
        with self._lock:
            return {
                "investigation_id": self.investigation_id,
                "ring_id": self.ring_id,
                "dominant_signal": self.dominant_signal,
                "trigger_tx_token": self.trigger_tx_token,
                "completed_agents": list(self.agent_outputs.keys()),
                "agent_outputs": self.agent_outputs,
                "open_challenges": self.open_challenges,
                "resolved_challenges": self.resolved_challenges,
                "uncertainty_flags": self.uncertainty_flags,
                "confidence_breakdown": self.confidence_breakdown,
                "tool_observations_count": len(self.tool_observations),
                "recent_messages": [
                    {
                        "from": m.from_agent,
                        "to": m.to_agent,
                        "type": m.message_type,
                        "summary": m.summary,
                    }
                    for m in self.messages[-12:]
                ],
                "valid_evidence_catalog": self.available_evidence_catalog(),
            }

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "investigation_id": self.investigation_id,
                "ring_id": self.ring_id,
                "dominant_signal": self.dominant_signal,
                "status": self.status,
                "completed_agents": list(self.agent_outputs.keys()),
                "agent_outputs": self.agent_outputs,
                "open_challenges": self.open_challenges,
                "resolved_challenges": self.resolved_challenges,
                "planner_history": self.planner_history,
                "messages": [m.to_dict() for m in self.messages],
                "debate_session": self.debate_session,
                "valid_evidence_count": len(self.valid_refs),
            }
