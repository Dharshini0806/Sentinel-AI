"""Gemini-Powered Dynamic Planning Orchestrator over Shared Investigation Blackboard."""

from __future__ import annotations

import time
import traceback
import uuid
from typing import Any, Callable

from backend.agents.blackboard import InvestigationBlackboard
from backend.agents.debate import DebateSession
from backend.agents.gemini_runtime import (
    GeminiAgentClient,
    GeminiConfigError,
    GeminiRuntimeError,
)
from backend.agents.registry import AGENT_SPECS
from backend.agents.tools import tool_compute_confidence_meter
from backend.graph_engine import TemporalGraphEngine
from backend.models import AuditEvent, ConfidenceBreakdown, EvidenceCitation, FraudCase, TimelineStep
from backend.str_generator import build_fiu_ind_str


class DynamicAgentOrchestrator:
    """Executes real Gemini-planned, Blackboard-mediated multi-agent investigations."""

    def __init__(
        self,
        graph_engine: TemporalGraphEngine,
        gemini_client: GeminiAgentClient | None = None,
        on_timeline_step: Callable[[TimelineStep], None] | None = None,
        on_case_updated: Callable[[FraudCase], None] | None = None,
        on_blackboard_updated: Callable[[dict[str, Any]], None] | None = None,
        on_investigation_started: Callable[[dict[str, Any]], None] | None = None,
        on_debate_progress: Callable[[dict[str, Any]], None] | None = None,
        on_confidence_updated: Callable[[dict[str, Any]], None] | None = None,
        on_orchestrator_verdict: Callable[[dict[str, Any]], None] | None = None,
        step_delay_sec: float = 0.04,
    ) -> None:
        self.graph_engine = graph_engine
        self.gemini = gemini_client or GeminiAgentClient()
        self.on_timeline_step = on_timeline_step
        self.on_case_updated = on_case_updated
        self.on_blackboard_updated = on_blackboard_updated
        self.on_investigation_started = on_investigation_started
        self.on_debate_progress = on_debate_progress
        self.on_confidence_updated = on_confidence_updated
        self.on_orchestrator_verdict = on_orchestrator_verdict
        self.step_delay_sec = step_delay_sec

    def _emit_step(
        self,
        steps: list[TimelineStep],
        blackboard: InvestigationBlackboard,
        step: TimelineStep,
    ) -> None:
        steps.append(step)
        if self.on_timeline_step:
            self.on_timeline_step(step)
        if self.on_blackboard_updated:
            self.on_blackboard_updated(blackboard.to_dict())
        if self.step_delay_sec > 0:
            time.sleep(self.step_delay_sec)

    def investigate_ring(self, trigger: dict[str, Any]) -> FraudCase:
        """Runs a live Gemini multi-agent investigation mediated by InvestigationBlackboard."""
        ring_id = trigger["ring_id"]
        dominant_signal = trigger["dominant_signal"]
        trigger_tx = trigger["trigger_tx_token"]
        forensics = self.graph_engine.compute_ring_forensics(ring_id)
        inv_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
        case_id = f"CASE-{uuid.uuid4().hex[:6].upper()}"

        blackboard = InvestigationBlackboard(
            investigation_id=inv_id,
            ring_id=ring_id,
            dominant_signal=dominant_signal,
            trigger_tx_token=trigger_tx,
            forensics=forensics,
            graph_engine=self.graph_engine,
        )

        # Anchor initial pre-screener observation onto the Blackboard
        trigger_cite = blackboard.valid_refs.get(
            f"metric_trigger_{ring_id}",
            next(iter(blackboard.valid_refs.values())),
        )
        blackboard.post_message(
            from_agent="PRE_SCREENER",
            to_agent="AGENT_ORCH",
            message_type="SYSTEM_NOTICE",
            summary=f"Pre-screener triggered {inv_id} on {dominant_signal} across {forensics.get('bank_count', 1)} banks.",
            structured_payload=trigger,
            evidence_references=[trigger_cite],
        )

        baseline_bd = tool_compute_confidence_meter(forensics)
        blackboard.confidence_breakdown = baseline_bd.to_dict()

        if self.on_investigation_started:
            init_banks = forensics.get("banks", [])
            init_accts = sorted(
                {e["src_acct_token"] for e in forensics.get("edges", [])}
                | {e["dst_acct_token"] for e in forensics.get("edges", [])}
            )
            init_txs = [e["tx_token"] for e in forensics.get("edges", [])]
            init_tier = (
                "CRITICAL_CONSORTIUM_FREEZE_AND_STR"
                if baseline_bd.final_score >= 85.0
                else ("RECOMMEND_PND_HOLD" if baseline_bd.final_score >= 70.0 else "STEP_UP_CHALLENGE")
            )
            init_typology = f"{forensics.get('scenario_tag', 'MULE')}_NETWORK (INVESTIGATING)"
            init_rationale = (
                f"Pre-screener telemetry triggered {inv_id} on {dominant_signal} across {len(init_banks)} banks "
                f"(baseline weighted confidence {baseline_bd.final_score}/100). Multi-agent Gemini swarm actively investigating."
            )
            init_str = build_fiu_ind_str(
                case_id=case_id,
                ring_id=ring_id,
                typology=init_typology,
                forensics=forensics,
                confidence=baseline_bd,
                executive_rationale=init_rationale,
                recommended_action=init_tier,
            )
            self.on_investigation_started(
                {
                    "investigation_id": inv_id,
                    "case_id": case_id,
                    "ring_id": ring_id,
                    "scenario_tag": forensics.get("scenario_tag", "ANOMALY"),
                    "dominant_signal": dominant_signal,
                    "trigger_tx_token": trigger_tx,
                    "typology": init_typology,
                    "recommended_action": init_tier,
                    "confidence": baseline_bd.to_dict(),
                    "involved_banks": init_banks,
                    "total_exposure_inr": forensics.get("unique_exposure_inr", 0.0),
                    "suspect_account_tokens": init_accts,
                    "suspect_tx_tokens": init_txs,
                    "summary": init_rationale,
                    "str_report": init_str,
                    "timestamp_ms": int(time.time() * 1000),
                }
            )

        steps: list[TimelineStep] = []
        seq = 1

        def next_seq() -> int:
            nonlocal seq
            val = seq
            seq += 1
            return val

        def current_conf_score() -> float:
            if blackboard.confidence_breakdown and blackboard.confidence_breakdown.get("final_score") is not None:
                return round(float(blackboard.confidence_breakdown["final_score"]), 1)
            bd = tool_compute_confidence_meter(
                forensics,
                id_res=blackboard.agent_outputs.get("AGENT_ID"),
                tx_res=blackboard.agent_outputs.get("AGENT_TX"),
                graph_res=blackboard.agent_outputs.get("AGENT_GRAPH"),
                rebuttal_verified=bool(blackboard.resolved_challenges),
            )
            return round(float(bd.final_score), 1)

        def handle_tool_call(agent_id: str, tool_name: str, result: dict[str, Any]) -> None:
            spec = AGENT_SPECS[agent_id]
            cites = self._pick_valid_citations(blackboard, [trigger_cite])
            conf_now = current_conf_score()
            self._emit_step(
                steps,
                blackboard,
                TimelineStep(
                    step_id=f"STEP-{uuid.uuid4().hex[:8]}",
                    investigation_id=inv_id,
                    seq=next_seq(),
                    timestamp_ms=int(time.time() * 1000),
                    step_type="TOOL_CALL",
                    agent_id=agent_id,
                    agent_name=spec.name,
                    agent_goal=spec.goal,
                    title=f"Tool Executed → {tool_name}",
                    reasoning=f"Invoked deterministic forensic tool `{tool_name}` and posted observation to Blackboard.",
                    citations=cites,
                    tool_used=tool_name,
                    tool_output_summary=str({k: v for k, v in list(result.items())[:4]})[:180],
                    structured_output=result,
                    confidence_score=conf_now,
                    duration_ms=12,
                    execution_mode="GEMINI_TOOL_CALL",
                ),
            )

        orch_spec = AGENT_SPECS["AGENT_ORCH"]
        final_containment_tier = "RECOMMEND_PND_HOLD"
        debate_session = DebateSession(
            investigation_id=inv_id,
            ring_id=ring_id,
            topic=f"Cross-bank fraud liability and containment for {ring_id} ({dominant_signal})",
        )
        debate_round = 1
        last_plan_cites: list[EvidenceCitation] = [trigger_cite]
        last_plan_rationale = "Orchestrator collected specialist debate submissions."

        try:
            # Dynamic Gemini Planning Loop (up to 12 adaptive steps)
            for _ in range(12):
                t_plan_start = time.perf_counter()
                plan_json, plan_cites = self.gemini.run_orchestrator_plan(orch_spec, blackboard)
                plan_ms = max(1, int((time.perf_counter() - t_plan_start) * 1000))
                next_agent = plan_json["next_agent"]
                action_type = plan_json["action_type"]
                rationale = plan_json["planning_rationale"]
                challenge_query = plan_json.get("challenge_query", "").strip()
                final_containment_tier = plan_json.get("containment_tier", final_containment_tier)
                is_done = bool(plan_json.get("investigation_complete"))
                curr_conf = current_conf_score()
                last_plan_cites = plan_cites
                last_plan_rationale = rationale

                blackboard.planner_history.append(plan_json)
                blackboard.post_message(
                    from_agent="AGENT_ORCH",
                    to_agent=next_agent,
                    message_type="CHALLENGE" if action_type == "DISPATCH_CHALLENGE" else "PLAN_DISPATCH",
                    summary=rationale,
                    structured_payload=plan_json,
                    evidence_references=plan_cites,
                )

                self._emit_step(
                    steps,
                    blackboard,
                    TimelineStep(
                        step_id=f"STEP-{uuid.uuid4().hex[:8]}",
                        investigation_id=inv_id,
                        seq=next_seq(),
                        timestamp_ms=int(time.time() * 1000),
                        step_type="PLANNER_DECISION",
                        agent_id="AGENT_ORCH",
                        agent_name=orch_spec.name,
                        agent_goal=orch_spec.goal,
                        title=f"Dynamic Plan → {next_agent} ({action_type})",
                        reasoning=rationale,
                        citations=plan_cites,
                        tool_used="read_blackboard_summary",
                        tool_output_summary=f"Next: {next_agent}",
                        structured_output=plan_json,
                        confidence_score=curr_conf,
                        duration_ms=plan_ms,
                        next_planned_agent=next_agent,
                        execution_mode="GEMINI_STRUCTURED",
                    ),
                )

                if action_type == "FINALIZE_GATE" or next_agent == "ACTION_GATE" or is_done:
                    if "AGENT_RISK" in blackboard.agent_outputs and "AGENT_XAI" in blackboard.agent_outputs:
                        self._emit_step(
                            steps,
                            blackboard,
                            TimelineStep(
                                step_id=f"STEP-{uuid.uuid4().hex[:8]}",
                                investigation_id=inv_id,
                                seq=next_seq(),
                                timestamp_ms=int(time.time() * 1000),
                                step_type="ACTION_GATE",
                                agent_id="AGENT_ORCH",
                                agent_name=orch_spec.name,
                                agent_goal=orch_spec.goal,
                                title=f"Containment Gate → {final_containment_tier}",
                                reasoning=rationale,
                                citations=plan_cites,
                                tool_used="execute_containment_playbook",
                                tool_output_summary=f"{case_id} | {final_containment_tier}",
                                structured_output=plan_json,
                                confidence_score=curr_conf,
                                duration_ms=plan_ms,
                                execution_mode="GEMINI_STRUCTURED",
                            ),
                        )
                        break
                    # If planner picked ACTION_GATE prematurely, dispatch the missing closing specialist
                    next_agent = "AGENT_RISK" if "AGENT_RISK" not in blackboard.agent_outputs else "AGENT_XAI"
                    action_type = "DISPATCH_SPECIALIST"

                if next_agent not in AGENT_SPECS or next_agent == "AGENT_ORCH":
                    raise GeminiRuntimeError(f"Orchestrator selected invalid specialist target: {next_agent}")

                spec = AGENT_SPECS[next_agent]
                is_challenge_turn = action_type == "DISPATCH_CHALLENGE" or bool(
                    [c for c in blackboard.open_challenges if c["target_agent"] == next_agent]
                )

                if is_challenge_turn and challenge_query:
                    blackboard.add_challenge("AGENT_ORCH", next_agent, challenge_query)

                task_instruction = (
                    f"Respond to CHALLENGE query: {challenge_query}"
                    if is_challenge_turn and challenge_query
                    else f"Execute your specialist investigation goal for ring {ring_id} and post structured findings to the Blackboard."
                )

                t_agent_start = time.perf_counter()
                agent_json, agent_cites, _ = self.gemini.run_specialist_agent(
                    spec,
                    blackboard,
                    task_instruction=task_instruction,
                    on_tool_call=handle_tool_call,
                )
                agent_ms = max(1, int((time.perf_counter() - t_agent_start) * 1000))

                blackboard.record_agent_output(next_agent, agent_json)
                if next_agent in ("AGENT_ID", "AGENT_TX", "AGENT_GRAPH", "AGENT_RISK") or is_challenge_turn:
                    if is_challenge_turn:
                        blackboard.resolve_challenges_for(next_agent, agent_json.get("reasoning", ""))
                    bd = tool_compute_confidence_meter(
                        forensics,
                        id_res=blackboard.agent_outputs.get("AGENT_ID"),
                        tx_res=blackboard.agent_outputs.get("AGENT_TX"),
                        graph_res=blackboard.agent_outputs.get("AGENT_GRAPH"),
                        rebuttal_verified=bool(blackboard.resolved_challenges),
                    )
                    blackboard.confidence_breakdown = bd.to_dict()
                if is_challenge_turn:
                    step_type = "REBUTTAL"
                    msg_type = "REBUTTAL"
                    title = f"Challenge Rebuttal ({spec.name})"
                elif next_agent == "AGENT_RISK":
                    if agent_json.get("needs_challenge") and agent_json.get("challenge_query"):
                        target = agent_json.get("challenge_target") or "AGENT_TX"
                        blackboard.add_challenge("AGENT_RISK", target, agent_json["challenge_query"])
                        step_type = "CHALLENGE"
                        msg_type = "CHALLENGE"
                        title = f"Counterfactual Challenge → {target}"
                    else:
                        step_type = "CONFIDENCE_CALC"
                        msg_type = "CONFIDENCE_VERDICT"
                        title = f"Confidence Locked: {agent_json.get('final_score')}/100 ({agent_json.get('confidence_tier')})"
                else:
                    step_type = "AGENT_THOUGHT"
                    msg_type = "AGENT_FINDING"
                    title = agent_json.get("key_finding") or f"{spec.name} Structured Assessment"

                step_conf = self._extract_step_confidence(next_agent, agent_json, blackboard)

                blackboard.post_message(
                    from_agent=next_agent,
                    to_agent="BLACKBOARD",
                    message_type=msg_type,
                    summary=agent_json.get("reasoning", ""),
                    structured_payload=agent_json,
                    evidence_references=agent_cites,
                )

                # Record agent's structured submission into DebateSession
                debate_stance = (
                    "REBUTTAL"
                    if step_type == "REBUTTAL"
                    else ("CHALLENGE_BENIGN" if step_type == "CHALLENGE" else "SUPPORT_FRAUD")
                )
                raw_debate_conf = (
                    step_conf
                    if step_conf is not None
                    else (blackboard.confidence_breakdown or {}).get("final_score", 75.0)
                )
                try:
                    debate_conf = max(0.0, min(100.0, float(raw_debate_conf if raw_debate_conf is not None else 75.0)))
                except (TypeError, ValueError):
                    debate_conf = 75.0
                debate_reasoning = str(agent_json.get("reasoning") or agent_json.get("key_finding") or title).strip()
                debate_arg = debate_session.submit_argument(
                    agent_id=next_agent,
                    agent_name=spec.name,
                    claim=title,
                    evidence=agent_cites,
                    confidence=debate_conf,
                    reasoning=debate_reasoning,
                    stance=debate_stance,
                    round_num=debate_round,
                )
                if self.on_debate_progress:
                    self.on_debate_progress(
                        {
                            "investigation_id": inv_id,
                            "case_id": case_id,
                            "ring_id": ring_id,
                            "session_id": debate_session.session_id,
                            "submission": debate_arg.to_dict(),
                            "submission_count": len(debate_session.submissions),
                        }
                    )
                if self.on_confidence_updated and (step_conf is not None or blackboard.confidence_breakdown):
                    self.on_confidence_updated(
                        {
                            "investigation_id": inv_id,
                            "case_id": case_id,
                            "agent_id": next_agent,
                            "agent_name": spec.name,
                            "confidence_score": debate_conf,
                            "confidence_breakdown": blackboard.confidence_breakdown,
                            "timestamp_ms": int(time.time() * 1000),
                        }
                    )
                if step_type in ("CHALLENGE", "REBUTTAL"):
                    debate_round += 1

                self._emit_step(
                    steps,
                    blackboard,
                    TimelineStep(
                        step_id=f"STEP-{uuid.uuid4().hex[:8]}",
                        investigation_id=inv_id,
                        seq=next_seq(),
                        timestamp_ms=int(time.time() * 1000),
                        step_type=step_type,
                        agent_id=next_agent,
                        agent_name=spec.name,
                        agent_goal=spec.goal,
                        title=title,
                        reasoning=agent_json.get("reasoning", ""),
                        citations=agent_cites,
                        tool_used=spec.tools[0]["name"] if spec.tools else None,
                        tool_output_summary=title,
                        structured_output=agent_json,
                        confidence_score=step_conf,
                        duration_ms=agent_ms,
                        next_planned_agent=agent_json.get("challenge_target") if step_type == "CHALLENGE" else None,
                        execution_mode="GEMINI_STRUCTURED",
                    ),
                )

            if debate_session.submissions:
                raw_final_conf = (blackboard.confidence_breakdown or {}).get(
                    "final_score",
                    blackboard.agent_outputs.get("AGENT_RISK", {}).get("final_score", 80.0),
                )
                try:
                    final_conf_val = max(0.0, min(100.0, float(raw_final_conf if raw_final_conf is not None else 80.0)))
                except (TypeError, ValueError):
                    final_conf_val = 80.0
                verdict = debate_session.collect_and_synthesize(
                    orchestrator_claim=f"Consortium verdict: {final_containment_tier}",
                    orchestrator_evidence=last_plan_cites,
                    orchestrator_confidence=final_conf_val,
                    orchestrator_reasoning=last_plan_rationale,
                )
                blackboard.debate_session = debate_session.to_dict()
                if self.on_orchestrator_verdict:
                    self.on_orchestrator_verdict(
                        {
                            "investigation_id": inv_id,
                            "case_id": case_id,
                            "ring_id": ring_id,
                            "verdict": verdict,
                            "timestamp_ms": int(time.time() * 1000),
                        }
                    )

            blackboard.status = "COMPLETED"
            return self._build_completed_case(
                case_id=case_id,
                inv_id=inv_id,
                ring_id=ring_id,
                forensics=forensics,
                blackboard=blackboard,
                steps=steps,
                containment_tier=final_containment_tier,
            )

        except (GeminiConfigError, GeminiRuntimeError, Exception) as exc:
            if not isinstance(exc, (GeminiConfigError, GeminiRuntimeError)):
                print(f"[orchestrator] Unexpected error during {inv_id}: {exc}", flush=True)
                traceback.print_exc()
            err_kind = "GEMINI_CONFIG_REQUIRED" if isinstance(exc, GeminiConfigError) else "GEMINI_RUNTIME_ERROR"
            blackboard.status = err_kind
            blackboard.post_message(
                from_agent="GEMINI_RUNTIME",
                to_agent="BLACKBOARD",
                message_type="SYSTEM_NOTICE",
                summary=str(exc),
                structured_payload={"error_type": err_kind, "message": str(exc)},
                evidence_references=[trigger_cite],
            )
            self._emit_step(
                steps,
                blackboard,
                TimelineStep(
                    step_id=f"STEP-{uuid.uuid4().hex[:8]}",
                    investigation_id=inv_id,
                    seq=next_seq(),
                    timestamp_ms=int(time.time() * 1000),
                    step_type="GEMINI_ERROR",
                    agent_id="AGENT_ORCH",
                    agent_name="Gemini Multi-Agent Runtime",
                    agent_goal=orch_spec.goal,
                    title=err_kind.replace("_", " "),
                    reasoning=str(exc),
                    citations=[trigger_cite],
                    confidence_score=None,
                    duration_ms=0,
                    execution_mode=err_kind,
                ),
            )
            return self._build_blocked_case(
                case_id=case_id,
                inv_id=inv_id,
                ring_id=ring_id,
                forensics=forensics,
                blackboard=blackboard,
                steps=steps,
                debate_session=debate_session,
                err_kind=err_kind,
                err_msg=str(exc),
            )

    def _build_completed_case(
        self,
        *,
        case_id: str,
        inv_id: str,
        ring_id: str,
        forensics: dict[str, Any],
        blackboard: InvestigationBlackboard,
        steps: list[TimelineStep],
        containment_tier: str,
    ) -> FraudCase:
        # Ensure ConfidenceBreakdown dataclass is populated cleanly from Blackboard or deterministic fusion
        if blackboard.confidence_breakdown:
            bd_dict = blackboard.confidence_breakdown
            from backend.models import ConfidenceFactor
            confidence = ConfidenceBreakdown(
                final_score=bd_dict["final_score"],
                tier=bd_dict["tier"],
                formula=bd_dict["formula"],
                factors=[ConfidenceFactor(**f) for f in bd_dict["factors"]],
            )
        else:
            confidence = tool_compute_confidence_meter(
                forensics,
                id_res=blackboard.agent_outputs.get("AGENT_ID"),
                tx_res=blackboard.agent_outputs.get("AGENT_TX"),
                graph_res=blackboard.agent_outputs.get("AGENT_GRAPH"),
                rebuttal_verified=bool(blackboard.resolved_challenges),
            )

        risk_out = blackboard.agent_outputs.get("AGENT_RISK", {})
        xai_out = blackboard.agent_outputs.get("AGENT_XAI", {})
        typology = risk_out.get("typology") or f"{forensics.get('scenario_tag', 'MULE')}_NETWORK"
        executive_rationale = xai_out.get("executive_rationale") or xai_out.get("reasoning") or risk_out.get("reasoning", "")

        now_ms = int(time.time() * 1000)
        banks = forensics.get("banks", [])
        suspect_accounts = sorted(
            {e["src_acct_token"] for e in forensics.get("edges", [])}
            | {e["dst_acct_token"] for e in forensics.get("edges", [])}
        )
        suspect_txs = [e["tx_token"] for e in forensics.get("edges", [])]

        str_report = build_fiu_ind_str(
            case_id=case_id,
            ring_id=ring_id,
            typology=typology,
            forensics=forensics,
            confidence=confidence,
            executive_rationale=executive_rationale,
            recommended_action=containment_tier,
        )

        priority = (
            "P1_CRITICAL"
            if confidence.tier == "CRITICAL"
            else ("P2_HIGH" if confidence.tier == "HIGH" else ("P3_MEDIUM" if confidence.tier == "ELEVATED" else "P4_LOW"))
        )
        initial_audit = AuditEvent(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            case_id=case_id,
            timestamp_ms=now_ms,
            actor="AGENT_ORCH",
            action="CASE_CREATED",
            from_status="NONE",
            to_status="OPEN",
            notes=f"Investigation {inv_id} completed with {confidence.final_score}/100 ({confidence.tier}); recommended {containment_tier}.",
            metadata={"typology": typology, "exposure_inr": forensics.get("unique_exposure_inr", 0.0)},
        )

        case = FraudCase(
            case_id=case_id,
            investigation_id=inv_id,
            ring_id=ring_id,
            typology=typology,
            status="OPEN",
            queue="ACTIVE",
            assigned_analyst="Unassigned",
            priority=priority,
            severity=confidence.tier,
            recommended_action=containment_tier,
            confidence=confidence,
            total_exposure_inr=forensics.get("unique_exposure_inr", 0.0),
            involved_banks=banks,
            suspect_account_tokens=suspect_accounts,
            suspect_tx_tokens=suspect_txs,
            bank_hold_status={b: "HOLD_RECOMMENDED" for b in banks},
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            summary=executive_rationale,
            timeline_steps=steps,
            blackboard=blackboard.to_dict(),
            debate_session=blackboard.debate_session or {},
            str_report=str_report,
            audit_trail=[initial_audit],
        )
        if self.on_case_updated:
            self.on_case_updated(case)
        return case

    def _build_blocked_case(
        self,
        *,
        case_id: str,
        inv_id: str,
        ring_id: str,
        forensics: dict[str, Any],
        blackboard: InvestigationBlackboard,
        steps: list[TimelineStep],
        debate_session: DebateSession | None = None,
        err_kind: str,
        err_msg: str,
    ) -> FraudCase:
        now_ms = int(time.time() * 1000)
        banks = forensics.get("banks", [])
        suspect_accounts = sorted(
            {e["src_acct_token"] for e in forensics.get("edges", [])}
            | {e["dst_acct_token"] for e in forensics.get("edges", [])}
        )
        suspect_txs = [e["tx_token"] for e in forensics.get("edges", [])]

        if err_kind == "GEMINI_CONFIG_REQUIRED":
            confidence = ConfidenceBreakdown(
                final_score=0.0,
                tier="LOW",
                formula="Awaiting Gemini multi-agent reasoning (no simulated scores emitted).",
                factors=[],
            )
            typology = f"PENDING_GEMINI ({forensics.get('scenario_tag', 'ANOMALY')})"
            rec_action = "CONFIGURE_GEMINI_API_KEY"
            priority = "P3_MEDIUM"
            hold_status = {b: "AWAITING_AI" for b in banks}
            str_report: dict[str, Any] = {}
            debate_out: dict[str, Any] = {}
        else:
            # Preserve real 5-factor telemetry ConfidenceBreakdown, STR report, and any completed Gemini specialist submissions
            confidence = tool_compute_confidence_meter(
                forensics,
                id_res=blackboard.agent_outputs.get("AGENT_ID"),
                tx_res=blackboard.agent_outputs.get("AGENT_TX"),
                graph_res=blackboard.agent_outputs.get("AGENT_GRAPH"),
                rebuttal_verified=bool(blackboard.resolved_challenges),
            )
            blackboard.confidence_breakdown = confidence.to_dict()
            typology = (
                blackboard.agent_outputs.get("AGENT_RISK", {}).get("typology")
                or f"{forensics.get('scenario_tag', 'MULE')}_NETWORK (PARTIAL_AI)"
            )
            rec_action = (
                "CRITICAL_CONSORTIUM_FREEZE_AND_STR"
                if confidence.final_score >= 85.0
                else ("RECOMMEND_PND_HOLD" if confidence.final_score >= 70.0 else "STEP_UP_CHALLENGE")
            )
            priority = (
                "P1_CRITICAL"
                if confidence.tier == "CRITICAL"
                else ("P2_HIGH" if confidence.tier == "HIGH" else ("P3_MEDIUM" if confidence.tier == "ELEVATED" else "P4_LOW"))
            )
            hold_status = {b: "HOLD_RECOMMENDED" for b in banks}
            if debate_session and debate_session.submissions:
                verdict = debate_session.collect_and_synthesize(
                    orchestrator_claim=f"Partial consensus ({rec_action}) after {err_kind}",
                    orchestrator_evidence=list(blackboard.valid_refs.values())[:2],
                    orchestrator_confidence=confidence.final_score,
                    orchestrator_reasoning=f"Synthesized {len(debate_session.submissions)} specialist submissions prior to {err_msg}",
                )
                blackboard.debate_session = debate_session.to_dict()
                if self.on_orchestrator_verdict:
                    self.on_orchestrator_verdict(
                        {
                            "investigation_id": inv_id,
                            "case_id": case_id,
                            "ring_id": ring_id,
                            "verdict": verdict,
                            "timestamp_ms": now_ms,
                        }
                    )
            debate_out = blackboard.debate_session or {}
            str_report = build_fiu_ind_str(
                case_id=case_id,
                ring_id=ring_id,
                typology=typology,
                forensics=forensics,
                confidence=confidence,
                executive_rationale=(
                    f"Telemetry-verified cross-bank anomaly ({confidence.final_score}/100, {confidence.tier}) "
                    f"with {len(blackboard.agent_outputs)} Gemini specialists completed prior to API interruption: {err_msg}"
                ),
                recommended_action=rec_action,
            )

        blocked_audit = AuditEvent(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            case_id=case_id,
            timestamp_ms=now_ms,
            actor="GEMINI_RUNTIME",
            action=err_kind,
            from_status="NONE",
            to_status=err_kind,
            notes=err_msg,
        )
        case = FraudCase(
            case_id=case_id,
            investigation_id=inv_id,
            ring_id=ring_id,
            typology=typology,
            status=err_kind,
            queue="ACTIVE",
            assigned_analyst="Unassigned",
            priority=priority,
            severity=confidence.tier,
            recommended_action=rec_action,
            confidence=confidence,
            total_exposure_inr=forensics.get("unique_exposure_inr", 0.0),
            involved_banks=banks,
            suspect_account_tokens=suspect_accounts if err_kind != "GEMINI_CONFIG_REQUIRED" else [],
            suspect_tx_tokens=suspect_txs,
            bank_hold_status=hold_status,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            summary=err_msg,
            timeline_steps=steps,
            blackboard=blackboard.to_dict(),
            debate_session=debate_out,
            str_report=str_report,
            audit_trail=[blocked_audit],
        )
        if self.on_case_updated:
            self.on_case_updated(case)
        return case

    def run_debate_session(
        self,
        blackboard: InvestigationBlackboard,
        *,
        topic: str | None = None,
        agent_ids: list[str] | None = None,
        round_num: int = 1,
    ) -> DebateSession:
        """Executes a structured DebateSession where each specialist submits claim/evidence/confidence/reasoning and Orchestrator collects all responses."""
        participants = agent_ids or ["AGENT_ID", "AGENT_TX", "AGENT_GRAPH", "AGENT_RISK", "AGENT_XAI"]
        debate = DebateSession(
            investigation_id=blackboard.investigation_id,
            ring_id=blackboard.ring_id,
            topic=topic or f"Multi-agent fraud consensus for {blackboard.ring_id}",
        )
        for aid in participants:
            spec = AGENT_SPECS[aid]
            arg = self.gemini.run_debate_argument(
                spec,
                blackboard,
                debate,
                round_num=round_num,
            )
            blackboard.post_message(
                from_agent=aid,
                to_agent="AGENT_ORCH",
                message_type="DEBATE_SUBMISSION",
                summary=f"[{arg.stance} | {arg.confidence}/100] {arg.claim}",
                structured_payload=arg.to_dict(),
                evidence_references=arg.evidence,
            )

        collected = debate.collect_all_responses()
        confs = [v["confidence"] for v in collected.values()]
        mean_conf = round(sum(confs) / len(confs), 1) if confs else 0.0
        orch_cites = self._pick_valid_citations(blackboard, list(blackboard.valid_refs.values())[:1])
        debate.collect_and_synthesize(
            orchestrator_claim=f"Orchestrator collected {len(collected)} specialist submissions on {blackboard.ring_id}",
            orchestrator_evidence=orch_cites,
            orchestrator_confidence=mean_conf,
            orchestrator_reasoning=(
                f"Collected structured debate responses from {', '.join(sorted(collected.keys()))} "
                f"with mean specialist confidence {mean_conf}/100."
            ),
        )
        blackboard.debate_session = debate.to_dict()
        return debate

    @staticmethod
    def _extract_step_confidence(
        agent_id: str,
        agent_json: dict[str, Any],
        blackboard: InvestigationBlackboard,
    ) -> float | None:
        key_by_agent = {
            "AGENT_ID": "identity_risk_score",
            "AGENT_TX": "tx_risk_score",
            "AGENT_GRAPH": "graph_risk_score",
            "AGENT_RISK": "final_score",
        }
        raw: Any = None
        if agent_id in key_by_agent and agent_json.get(key_by_agent[agent_id]) is not None:
            raw = agent_json[key_by_agent[agent_id]]
        elif blackboard.confidence_breakdown and blackboard.confidence_breakdown.get("final_score") is not None:
            raw = blackboard.confidence_breakdown["final_score"]
        if raw is None:
            return None
        try:
            return round(max(0.0, min(100.0, float(raw))), 1)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _pick_valid_citations(
        blackboard: InvestigationBlackboard,
        fallback: list[EvidenceCitation],
    ) -> list[EvidenceCitation]:
        vals = list(blackboard.valid_refs.values())[:2]
        return vals if vals else fallback
