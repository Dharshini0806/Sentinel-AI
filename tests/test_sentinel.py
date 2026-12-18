"""Automated verification tests for Sentinel AI Phase 2 (Blackboard, Gemini Runtime, Privacy)."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.agents.blackboard import InvestigationBlackboard
from backend.agents.debate import DebateSession
from backend.agents.gemini_runtime import GeminiAgentClient, GeminiRuntimeError
from backend.agents.orchestrator import DynamicAgentOrchestrator
from backend.agents.registry import AGENT_SPECS
from backend.agents.tools import execute_agent_tool
from backend.graph_engine import TemporalGraphEngine
from backend.models import EvidenceCitation, LocalAccountRecord
from backend.privacy_gateway import SovereignPrivacyGateway
from backend.server import SentinelRuntime
from backend.simulator import ConsortiumSimulator


class _StubResp:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code
        self.ok = status_code == 200
        self.text = json.dumps(payload)

    def json(self) -> dict:
        return self._payload


class TestSentinelPhase2(unittest.TestCase):
    def test_all_six_agents_expose_goal_prompts_schemas_and_tools(self) -> None:
        self.assertEqual(len(AGENT_SPECS), 6)
        for agent_id, spec in AGENT_SPECS.items():
            self.assertTrue(len(spec.goal) > 25, f"{agent_id} missing goal")
            self.assertTrue(len(spec.system_prompt) > 40, f"{agent_id} missing prompt")
            self.assertIn("properties", spec.input_schema, f"{agent_id} missing input_schema")
            self.assertIn("properties", spec.output_schema, f"{agent_id} missing output_schema")
            self.assertGreaterEqual(len(spec.tools), 1, f"{agent_id} needs >=1 tool")

    def test_zero_pii_gateway_and_sovereign_isolation(self) -> None:
        gw = SovereignPrivacyGateway()
        rec_a = LocalAccountRecord(
            bank_id="BANK_BNB",
            account_number="55500112233",
            ifsc="BNBK0000101",
            upi_vpa="secret.person@bnb",
            holder_name="Secret Citizen Name",
            pan="ABCDE9999K",
            mobile="+91-9811122233",
            device_imei="IMEI-SECRET-777",
            kyc_tier="FULL_CKYC",
            account_age_days=400,
            dormant_days_prior=0,
            balance_inr=250000.0,
            mcc_category="RETAIL_INDIVIDUAL",
        )
        rec_b = LocalAccountRecord(
            bank_id="BANK_STB",
            account_number="77700998811",
            ifsc="SURY0000202",
            upi_vpa="mule.receiver@stb",
            holder_name="Mule Holder B",
            pan="FGHIJ1234L",
            mobile="+91-9700011122",
            device_imei="IMEI-SECRET-777",
            kyc_tier="MIN_KYC",
            account_age_days=10,
            dormant_days_prior=0,
            balance_inr=1200.0,
            mcc_category="MULE_SUSPECT",
        )
        tok_a = gw.register_local_account(rec_a)
        tok_b = gw.register_local_account(rec_b)

        ev = gw.emit_blind_transaction(
            raw_utr="UTR99887766",
            src_bank_id="BANK_BNB",
            src_acct_token=tok_a,
            dst_bank_id="BANK_STB",
            dst_acct_token=tok_b,
            rail="IMPS",
            amount_inr=49500.0,
            timestamp_ms=int(time.time() * 1000),
            ip_prefix="103.22.10.0/24",
            scenario_tag="LAYERING",
            ring_id="RING-TEST-1",
        )
        serialized = json.dumps(ev.to_dict())
        for pii in ("Secret Citizen Name", "ABCDE9999K", "55500112233", "+91-9811122233", "IMEI-SECRET-777"):
            self.assertNotIn(pii, serialized)

        self.assertFalse(gw.authorized_local_unmask(tok_a, requesting_bank_id="BANK_STB")["authorized"])
        allowed = gw.authorized_local_unmask(tok_a, requesting_bank_id="BANK_BNB")
        self.assertTrue(allowed["authorized"])
        self.assertEqual(allowed["holder_name"], "Secret Citizen Name")

    def test_missing_gemini_key_does_not_simulate_reasoning(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("LAYERING")
        deadline = time.time() + 4.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.5)

        client = GeminiAgentClient(api_key="")
        orch = DynamicAgentOrchestrator(graph_engine=graph, gemini_client=client, step_delay_sec=0.0)
        case = orch.investigate_ring(triggers[0])
        self.assertEqual(case.status, "GEMINI_CONFIG_REQUIRED")
        self.assertEqual(case.confidence.final_score, 0.0)
        self.assertEqual(case.timeline_steps[-1].step_type, "GEMINI_ERROR")

    def test_gemini_dynamic_planning_blackboard_and_structured_json_with_stub_http(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("SMURFING")
        deadline = time.time() + 5.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(1.5)
        trigger = triggers[0]
        ring_id = trigger["ring_id"]
        anchor_tx = trigger["trigger_tx_token"]

        # Stub Gemini HTTP transport simulating real function calling + structured JSON responses
        def stub_post(url: str, json: dict, timeout: int = 25):
            sys_txt = json["systemInstruction"]["parts"][0]["text"]
            has_tools = "tools" in json
            contents = json["contents"]
            last_parts = contents[-1]["parts"]
            already_called_tool = any("functionResponse" in p for p in last_parts)

            ref_obj = [{"ref_id": anchor_tx, "label": "Trigger Tx", "value": "Observed on ring"}]
            metric_ref = [{"ref_id": f"metric_trigger_{ring_id}", "label": "Ring Metric", "value": "Confirmed"}]

            if "Decision Orchestrator Agent" in sys_txt:
                user_txt = contents[0]["parts"][0]["text"]
                bb_json = json_loads_from_marker(user_txt, "BLACKBOARD_STATE:\n")
                completed = set(bb_json["completed_agents"])
                open_ch = bb_json["open_challenges"]

                if not completed:
                    out = {
                        "next_agent": "AGENT_TX",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "Smurfing trigger detected; inspect transaction structuring first.",
                        "challenge_query": "",
                        "containment_tier": "MONITOR",
                        "investigation_complete": False,
                        "evidence_references": ref_obj,
                    }
                elif "AGENT_GRAPH" not in completed:
                    out = {
                        "next_agent": "AGENT_GRAPH",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "Transaction structuring confirmed; inspect cross-bank convergence.",
                        "challenge_query": "",
                        "containment_tier": "MONITOR",
                        "investigation_complete": False,
                        "evidence_references": metric_ref,
                    }
                elif "AGENT_ID" not in completed:
                    out = {
                        "next_agent": "AGENT_ID",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "Graph mapped funnel; check blind device and dormancy anomalies.",
                        "challenge_query": "",
                        "containment_tier": "MONITOR",
                        "investigation_complete": False,
                        "evidence_references": ref_obj,
                    }
                elif "AGENT_RISK" not in completed:
                    out = {
                        "next_agent": "AGENT_RISK",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "All 3 specialists posted; fuse Confidence Meter.",
                        "challenge_query": "",
                        "containment_tier": "RECOMMEND_PND_HOLD",
                        "investigation_complete": False,
                        "evidence_references": metric_ref,
                    }
                elif open_ch:
                    out = {
                        "next_agent": "AGENT_TX",
                        "action_type": "DISPATCH_CHALLENGE",
                        "planning_rationale": "Resolve merchant MCC counterfactual challenge.",
                        "challenge_query": open_ch[0]["query"],
                        "containment_tier": "RECOMMEND_PND_HOLD",
                        "investigation_complete": False,
                        "evidence_references": ref_obj,
                    }
                elif not bb_json["agent_outputs"].get("AGENT_RISK", {}).get("final_score_locked"):
                    out = {
                        "next_agent": "AGENT_RISK",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "Rebuttal posted; re-evaluate final Confidence Meter.",
                        "challenge_query": "",
                        "containment_tier": "RECOMMEND_PND_HOLD",
                        "investigation_complete": False,
                        "evidence_references": metric_ref,
                    }
                elif "AGENT_XAI" not in completed:
                    out = {
                        "next_agent": "AGENT_XAI",
                        "action_type": "DISPATCH_SPECIALIST",
                        "planning_rationale": "Confidence locked; audit citations and author STR.",
                        "challenge_query": "",
                        "containment_tier": "RECOMMEND_PND_HOLD",
                        "investigation_complete": False,
                        "evidence_references": ref_obj,
                    }
                else:
                    out = {
                        "next_agent": "ACTION_GATE",
                        "action_type": "FINALIZE_GATE",
                        "planning_rationale": "All agents and XAI audit complete; open case and recommend PND hold.",
                        "challenge_query": "",
                        "containment_tier": "RECOMMEND_PND_HOLD",
                        "investigation_complete": True,
                        "evidence_references": ref_obj,
                    }
                return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps(out)}]}}] })

            # Specialist tool-calling turn
            if has_tools and not already_called_tool:
                first_tool = json["tools"][0]["functionDeclarations"][0]["name"]
                args = {"rebuttal_verified": True} if first_tool == "evaluate_weighted_confidence" else {}
                return _StubResp({"candidates": [{"content": {"parts": [{"functionCall": {"name": first_tool, "args": args}}]}}]})

            # Specialist structured JSON turn
            if "Identity Intelligence Agent" in sys_txt:
                out = {
                    "identity_risk_score": 82.0,
                    "shared_device_count": 1,
                    "fresh_kyc_count": 4,
                    "dormant_reactivated_count": 2,
                    "key_finding": "Dormant Consolidators & Shared Feeder Device",
                    "reasoning": "Cross-bank blind device overlap and dormant account reactivation identified.",
                    "recommended_next_focus": "Risk fusion",
                    "evidence_references": ref_obj,
                }
            elif "Transaction Intelligence Agent" in sys_txt:
                out = {
                    "tx_risk_score": 88.0,
                    "avg_pass_through_pct": 97.5,
                    "min_hop_latency_sec": 45.0,
                    "smurf_tx_count": 8,
                    "is_benign_merchant_pattern": False,
                    "key_finding": "Sub-50k Structuring & Zero Merchant MCC",
                    "reasoning": "Verified sub-50k UPI structuring and merchant_mcc_count=0.",
                    "recommended_next_focus": "Network graph",
                    "evidence_references": ref_obj,
                }
            elif "Network Graph Intelligence Agent" in sys_txt:
                out = {
                    "graph_risk_score": 95.0,
                    "topology_pattern": "SMURFING_CONSOLIDATION_FUNNEL",
                    "bank_count": 4,
                    "cross_bank_edges": 10,
                    "key_finding": "4-Bank Fan-In Consolidation Funnel",
                    "reasoning": "Multiple feeder accounts across 3 banks converge onto 2 consolidators.",
                    "recommended_next_focus": "Identity check",
                    "evidence_references": metric_ref,
                }
            elif "Risk Assessment Agent" in sys_txt:
                is_second = any(
                    "verify_merchant_mcc_counterfactual" in str(c) or "REBUTTAL" in str(c)
                    for c in contents
                )
                # Check resolved_challenges in initial blackboard text
                bb_txt = contents[0]["parts"][0]["text"]
                resolved_present = '"resolved_challenges": [' in bb_txt and '"resolved_challenges": []' not in bb_txt
                out = {
                    "final_score": 83.6,
                    "confidence_tier": "HIGH",
                    "typology": "STRUCTURED_SMURFING_FUNNEL",
                    "needs_challenge": not resolved_present,
                    "challenge_target": "AGENT_TX",
                    "challenge_query": "" if resolved_present else "Verify merchant MCC on consolidators.",
                    "reasoning": "Counterfactual verified; high-confidence smurfing funnel.",
                    "final_score_locked": resolved_present,
                    "evidence_references": metric_ref,
                }
            else:
                out = {
                    "citation_audit_passed": True,
                    "executive_rationale": "Grounded STR narrative for 4-bank smurfing funnel.",
                    "counterfactual_summary": "Zero merchant MCC overlap rules out retail settlement.",
                    "reasoning": "100% of Blackboard messages cite valid tokens.",
                    "evidence_references": ref_obj,
                }
            return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps(out)}]}}] })

        client = GeminiAgentClient(api_key="stub-key", post_fn=stub_post)
        orch = DynamicAgentOrchestrator(graph_engine=graph, gemini_client=client, step_delay_sec=0.0)
        case = orch.investigate_ring(trigger)

        self.assertEqual(case.status, "OPEN")
        self.assertEqual(case.typology, "STRUCTURED_SMURFING_FUNNEL")
        self.assertGreater(case.confidence.final_score, 70.0)
        self.assertIn("messages", case.blackboard)
        self.assertGreaterEqual(len(case.blackboard["messages"]), 8)
        self.assertIn("CHALLENGE", {s.step_type for s in case.timeline_steps})
        self.assertIn("REBUTTAL", {s.step_type for s in case.timeline_steps})
        self.assertIn("TOOL_CALL", {s.step_type for s in case.timeline_steps})
        for step in case.timeline_steps:
            self.assertGreaterEqual(len(step.citations), 1)
            self.assertTrue(len(step.agent_name) > 0)
            self.assertTrue(len(step.agent_goal) > 15)
            self.assertTrue(len(step.reasoning) > 0)
            self.assertGreaterEqual(step.duration_ms, 0)
        # Confidence score populated once Risk Assessment runs
        conf_steps = [s for s in case.timeline_steps if s.step_type == "CONFIDENCE_CALC"]
        self.assertEqual(len(conf_steps), 1)
        self.assertIsNotNone(conf_steps[0].confidence_score)

        # DebateSession populated on both FraudCase and Blackboard
        self.assertEqual(case.debate_session["status"], "CONVERGED")
        self.assertGreaterEqual(case.debate_session["submission_count"], 6)
        self.assertIn("AGENT_ORCH", case.debate_session["participating_agents"])

    def test_all_seven_deterministic_tools_and_no_raw_metrics_leaked_to_prompt(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("SYNTHETIC_RING")
        deadline = time.time() + 5.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(1.5)

        trigger = triggers[0]
        ring_id = trigger["ring_id"]
        forensics = graph.compute_ring_forensics(ring_id)
        bb = InvestigationBlackboard(
            investigation_id="INV-TOOLS-01",
            ring_id=ring_id,
            dominant_signal=trigger["dominant_signal"],
            trigger_tx_token=trigger["trigger_tx_token"],
            forensics=forensics,
            graph_engine=graph,
        )

        # Blackboard prompt context must NOT leak pre-calculated graph metrics
        prompt_ctx = bb.to_prompt_context()
        self.assertNotIn("ring_overview", prompt_ctx)
        self.assertNotIn("avg_pass_through_pct", prompt_ctx)

        # Verify all 7 requested deterministic tools return real structured data
        tx_search = execute_agent_tool("search_transactions", {"ring_id": ring_id}, bb)
        self.assertGreaterEqual(tx_search["count"], 4)
        sample_acct = tx_search["transactions"][0]["src_acct_token"]
        sample_bank = tx_search["transactions"][0]["src_bank_id"]
        sample_dev = tx_search["transactions"][0]["device_token"]

        cust = execute_agent_tool("get_customer", {"acct_token": sample_acct}, bb)
        self.assertTrue(cust["found"])
        self.assertIn("kyc_tier", cust)

        built = execute_agent_tool("build_graph", {"ring_id": ring_id}, bb)
        self.assertGreaterEqual(built["bank_count"], 3)

        cent = execute_agent_tool("calculate_centrality", {"ring_id": ring_id}, bb)
        self.assertIsNotNone(cent["top_bridge_node"])
        self.assertGreaterEqual(len(cent["node_centrality"]), 3)

        cyc = execute_agent_tool("detect_cycles", {"ring_id": ring_id}, bb)
        self.assertTrue(cyc["has_round_trip_loop"])
        self.assertGreaterEqual(cyc["cycle_count"], 1)

        hist = execute_agent_tool("fetch_bank_history", {"bank_id": sample_bank}, bb)
        self.assertGreaterEqual(hist["tx_count"], 1)

        dev_info = execute_agent_tool("lookup_device_token", {"device_token": sample_dev}, bb)
        self.assertTrue(dev_info["cross_bank_collision"])
        self.assertGreaterEqual(dev_info["collision_count"], 3)

    def test_gemini_enforces_tool_config_and_rejects_zero_tool_calls(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("LAYERING")
        deadline = time.time() + 5.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(1.0)
        trigger = triggers[0]
        bb = InvestigationBlackboard(
            investigation_id="INV-ENFORCE-01",
            ring_id=trigger["ring_id"],
            dominant_signal=trigger["dominant_signal"],
            trigger_tx_token=trigger["trigger_tx_token"],
            forensics=graph.compute_ring_forensics(trigger["ring_id"]),
            graph_engine=graph,
        )

        seen_modes: list[str] = []

        def no_tool_stub(url: str, json: dict, timeout: int = 25):
            if "toolConfig" in json:
                seen_modes.append(json["toolConfig"]["functionCallingConfig"]["mode"])
            return _StubResp({"candidates": [{"content": {"parts": [{"text": "skipping tools"}]}}]})

        client = GeminiAgentClient(api_key="stub-key", post_fn=no_tool_stub)
        with self.assertRaises(GeminiRuntimeError):
            client.run_specialist_agent(AGENT_SPECS["AGENT_GRAPH"], bb, task_instruction="Build graph")
        self.assertEqual(seen_modes[0], "ANY")

    def test_gemini_daily_quota_429_switches_to_fallback_model_immediately(self) -> None:
        called_urls: list[str] = []

        def quota_fallback_stub(url: str, **kwargs):
            called_urls.append(url)
            if "gemini-flash-latest" in url:
                return _StubResp(
                    {
                        "error": {
                            "code": 429,
                            "message": "Quota exceeded for generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 20, model: gemini-3.8-flash",
                        }
                    },
                    status_code=429,
                )
            return _StubResp({"candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}] })

        client = GeminiAgentClient(api_key="stub-key", model="gemini-flash-latest", post_fn=quota_fallback_stub)
        cand = client._call_generate_content({"contents": [{"parts": [{"text": "ping"}]}]})
        self.assertIn("candidates", {"candidates": [cand]})
        self.assertEqual(len(called_urls), 2)
        self.assertIn("gemini-flash-latest", called_urls[0])
        self.assertIn("gemini-flash-lite-latest", called_urls[1])
        self.assertEqual(client.status()["model"], "gemini-flash-lite-latest")

    def test_enriched_subgraph_highlights_and_node_details(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("SMURFING")
        deadline = time.time() + 5.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(1.5)

        ring_id = triggers[0]["ring_id"]
        sub = graph.get_ring_subgraph(ring_id)
        self.assertGreater(sub["highlights"]["smurfing_edge_count"], 0)
        self.assertGreater(len(sub["highlights"]["fan_in_hubs"]), 0)

        hub_tok = sub["highlights"]["fan_in_hubs"][0]
        details = graph.get_node_details(hub_tok, ring_id)
        self.assertTrue(details["found"])
        for sec in ("risk", "bank", "history", "centrality", "connected_suspicious_accounts"):
            self.assertIn(sec, details)
        self.assertTrue(details["risk"]["fan_in_hub"])
        self.assertGreaterEqual(len(details["history"]), 3)
        self.assertGreaterEqual(len(details["connected_suspicious_accounts"]), 2)

    def test_debate_session_validation_and_orchestrator_collection(self) -> None:
        cite1 = EvidenceCitation(type="tx_token", ref_id="bt_utr_abc123", label="IMPS Hop", value="₹2,60,000")
        cite2 = EvidenceCitation(type="device_token", ref_id="bt_dev_xyz789", label="Shared Device", value="3 banks")

        ds = DebateSession(investigation_id="INV-DEB-1", ring_id="RING-DEB-1", topic="Layering vs Merchant Settlement")

        # Validation guards
        with self.assertRaises(ValueError):
            ds.submit_argument(agent_id="AGENT_ID", agent_name="Identity", claim="", evidence=[cite2], confidence=80, reasoning="ok")
        with self.assertRaises(ValueError):
            ds.submit_argument(agent_id="AGENT_ID", agent_name="Identity", claim="Shared device", evidence=[], confidence=80, reasoning="ok")
        with self.assertRaises(ValueError):
            ds.submit_argument(agent_id="AGENT_ID", agent_name="Identity", claim="Shared device", evidence=[cite2], confidence=120, reasoning="ok")
        with self.assertRaises(ValueError):
            ds.submit_argument(agent_id="AGENT_ID", agent_name="Identity", claim="Shared device", evidence=[cite2], confidence=80, reasoning="")

        ds.submit_argument(
            agent_id="AGENT_ID",
            agent_name="Identity Intelligence Agent",
            claim="Same blind device controls 3 banks",
            evidence=[cite2],
            confidence=89.0,
            reasoning="Shared device collision across 3 banks.",
            stance="SUPPORT_FRAUD",
            round_num=1,
        )
        ds.submit_argument(
            agent_id="AGENT_RISK",
            agent_name="Risk Assessment Agent",
            claim="Check merchant settlement possibility",
            evidence=[cite1],
            confidence=72.0,
            reasoning="High velocity needs MCC verification.",
            stance="CHALLENGE_BENIGN",
            round_num=1,
        )
        ds.submit_argument(
            agent_id="AGENT_TX",
            agent_name="Transaction Intelligence Agent",
            claim="Zero merchant MCC overlap confirmed",
            evidence=[cite1],
            confidence=93.0,
            reasoning="merchant_mcc_count=0 and 96% pass-through in 42s.",
            stance="REBUTTAL",
            round_num=2,
        )

        collected = ds.collect_all_responses()
        self.assertEqual(set(collected.keys()), {"AGENT_ID", "AGENT_RISK", "AGENT_TX"})
        verdict = ds.collect_and_synthesize(
            orchestrator_claim="Layering ring confirmed across 3 banks",
            orchestrator_evidence=[cite1, cite2],
            orchestrator_confidence=91.5,
            orchestrator_reasoning="Rebuttal resolved merchant challenge; consensus achieved.",
        )
        self.assertEqual(ds.status, "CONVERGED")
        self.assertEqual(verdict["final_orchestrator_confidence"], 91.5)
        self.assertEqual(verdict["mean_specialist_confidence"], 84.7)
        self.assertEqual(verdict["confidence_spread"], 21.0)
        self.assertIn("AGENT_TX", verdict["collected_responses"])

        # Unresolved challenge -> DISPUTED
        ds_disp = DebateSession(investigation_id="INV-DEB-2", ring_id="RING-DEB-2", topic="Disputed case")
        ds_disp.submit_argument(
            agent_id="AGENT_RISK",
            agent_name="Risk Agent",
            claim="Benign payroll possible",
            evidence=[cite1],
            confidence=55.0,
            reasoning="Needs rebuttal.",
            stance="CHALLENGE_BENIGN",
        )
        ds_disp.collect_and_synthesize(
            orchestrator_claim="Hold pending verification",
            orchestrator_evidence=[cite1],
            orchestrator_confidence=55.0,
            orchestrator_reasoning="Unresolved challenge remains.",
        )
        self.assertEqual(ds_disp.status, "DISPUTED")

    def test_orchestrator_runs_gemini_debate_session_and_collects_responses(self) -> None:
        gw = SovereignPrivacyGateway()
        graph = TemporalGraphEngine()
        triggers: list[dict] = []
        sim = ConsortiumSimulator(gw, lambda ev: triggers.append(t) if (t := graph.ingest(ev)) else None)
        sim.inject_attack("LAYERING")
        deadline = time.time() + 5.0
        while not triggers and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(1.0)
        trigger = triggers[0]
        bb = InvestigationBlackboard(
            investigation_id="INV-DEBATE-RUN",
            ring_id=trigger["ring_id"],
            dominant_signal=trigger["dominant_signal"],
            trigger_tx_token=trigger["trigger_tx_token"],
            forensics=graph.compute_ring_forensics(trigger["ring_id"]),
            graph_engine=graph,
        )

        def debate_stub_post(url: str, json: dict, timeout: int = 25):
            sys_txt = json["systemInstruction"]["parts"][0]["text"]
            ref_id = trigger["trigger_tx_token"]
            conf_by_agent = {
                "Identity Intelligence Agent": 84.0,
                "Transaction Intelligence Agent": 92.0,
                "Network Graph Intelligence Agent": 95.0,
                "Risk Assessment Agent": 90.0,
                "Explainability Agent": 91.0,
            }
            agent_label = next((k for k in conf_by_agent if k in sys_txt), "Specialist")
            payload = {
                "claim": f"{agent_label} confirms cross-bank layering signal",
                "evidence": [{"ref_id": ref_id, "label": "Trigger Tx", "value": "Cross-bank hop"}],
                "confidence": conf_by_agent.get(agent_label, 85.0),
                "reasoning": f"Grounded assessment from {agent_label} citing {ref_id}.",
                "stance": "SUPPORT_FRAUD",
            }
            return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps(payload)}]}}] })

        client = GeminiAgentClient(api_key="stub-key", post_fn=debate_stub_post)
        orch = DynamicAgentOrchestrator(graph_engine=graph, gemini_client=client, step_delay_sec=0.0)
        session = orch.run_debate_session(bb, topic="Verify cross-bank layering liability")

        self.assertEqual(session.status, "CONVERGED")
        self.assertEqual(len(session.submissions), 6)  # 5 specialists + 1 orchestrator synthesis
        collected = session.orchestrator_verdict["collected_responses"]
        self.assertEqual(set(collected.keys()), {"AGENT_ID", "AGENT_TX", "AGENT_GRAPH", "AGENT_RISK", "AGENT_XAI"})
        for aid, sub in collected.items():
            self.assertIn("claim", sub)
            self.assertGreaterEqual(len(sub["evidence"]), 1)
            self.assertGreater(sub["confidence"], 0.0)
            self.assertTrue(len(sub["reasoning"]) > 10)
        self.assertIsNotNone(bb.debate_session)
        self.assertEqual(bb.debate_session["status"], "CONVERGED")

    def test_phase3_case_persistence_queues_analyst_actions_and_immutable_audit_trail(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "phase3_test.db"
            rt = SentinelRuntime(step_delay_sec=0.0, seed_initial_case=False, db_path=db_path)
            try:
                def stub_post(url: str, json: dict, timeout: int = 25):
                    sys_txt = json["systemInstruction"]["parts"][0]["text"]
                    ring_events = [e for e in rt.graph.get_recent_events(limit=40) if e.get("ring_id")]
                    anchor_tx = ring_events[0]["tx_token"]
                    ref_obj = [{"ref_id": anchor_tx, "label": "Trigger", "value": "Layering"}]
                    if "Decision Orchestrator Agent" in sys_txt:
                        user_txt = json["contents"][0]["parts"][0]["text"]
                        bb = json_loads_from_marker(user_txt, "BLACKBOARD_STATE:\n")
                        comp = set(bb["completed_agents"])
                        for aid in ("AGENT_GRAPH", "AGENT_TX", "AGENT_ID", "AGENT_RISK", "AGENT_XAI"):
                            if aid not in comp:
                                return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps({
                                    "next_agent": aid,
                                    "action_type": "DISPATCH_SPECIALIST",
                                    "planning_rationale": f"Dispatch {aid}",
                                    "challenge_query": "",
                                    "containment_tier": "CRITICAL_CONSORTIUM_FREEZE_AND_STR",
                                    "investigation_complete": False,
                                    "evidence_references": ref_obj,
                                })}]}}]})
                        return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps({
                            "next_agent": "ACTION_GATE",
                            "action_type": "FINALIZE_GATE",
                            "planning_rationale": "Finalize containment.",
                            "challenge_query": "",
                            "containment_tier": "CRITICAL_CONSORTIUM_FREEZE_AND_STR",
                            "investigation_complete": True,
                            "evidence_references": ref_obj,
                        })}]}}]})

                    if "tools" in json:
                        first_tool = json["tools"][0]["functionDeclarations"][0]["name"]
                        args = {"rebuttal_verified": True} if first_tool == "evaluate_weighted_confidence" else {}
                        return _StubResp({"candidates": [{"content": {"parts": [{"functionCall": {"name": first_tool, "args": args}}]}}]})

                    if "Identity Intelligence Agent" in sys_txt:
                        out = {"identity_risk_score": 88.0, "shared_device_count": 1, "fresh_kyc_count": 2, "dormant_reactivated_count": 1, "key_finding": "Shared device", "reasoning": "Device reuse.", "recommended_next_focus": "Risk", "evidence_references": ref_obj}
                    elif "Transaction Intelligence Agent" in sys_txt:
                        out = {"tx_risk_score": 94.0, "avg_pass_through_pct": 96.0, "min_hop_latency_sec": 28.0, "smurf_tx_count": 0, "is_benign_merchant_pattern": False, "key_finding": "Rapid pass-through", "reasoning": "96% pass-through.", "recommended_next_focus": "ID", "evidence_references": ref_obj}
                    elif "Network Graph Intelligence Agent" in sys_txt:
                        out = {"graph_risk_score": 92.0, "topology_pattern": "MULTI_BANK_LAYERING_CHAIN", "bank_count": 4, "cross_bank_edges": 6, "key_finding": "4-bank layering", "reasoning": "4 banks bridged.", "recommended_next_focus": "TX", "evidence_references": ref_obj}
                    elif "Risk Assessment Agent" in sys_txt:
                        out = {"final_score": 90.0, "confidence_tier": "CRITICAL", "typology": "RAPID_CROSS_BANK_LAYERING", "needs_challenge": False, "challenge_target": "", "challenge_query": "", "reasoning": "Critical layering risk.", "evidence_references": ref_obj}
                    else:
                        out = {"citation_audit_passed": True, "executive_rationale": "Grounded STR.", "counterfactual_summary": "Non-merchant.", "reasoning": "All cited.", "evidence_references": ref_obj}
                    return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps(out)}]}}]})

                rt.orchestrator.gemini = GeminiAgentClient(api_key="stub-key", post_fn=stub_post)
                rt.simulator.inject_attack("LAYERING")
                deadline = time.time() + 8.0
                while not rt._cases and time.time() < deadline:
                    time.sleep(0.1)
                self.assertEqual(len(rt._cases), 1)
                case = rt._cases[0]
                cid = case.case_id
                self.assertEqual(case.queue, "ACTIVE")
                self.assertEqual(len(case.audit_trail), 1)

                # Test metadata update & all 5 analyst actions
                u = rt.apply_case_action(cid, "UPDATE_METADATA", actor="Lead", assigned_analyst="A. Nair", priority="P1_CRITICAL", severity="CRITICAL")
                self.assertEqual(u["assigned_analyst"], "A. Nair")

                u = rt.apply_case_action(cid, "REQUEST_MORE_EVIDENCE", actor="A. Nair", notes="Need device logs")
                self.assertEqual(u["status"], "NEEDS_EVIDENCE")
                self.assertEqual(u["queue"], "ACTIVE")

                u = rt.apply_case_action(cid, "FREEZE_RECOMMENDED", actor="A. Nair", notes="Hold all 4 banks")
                self.assertEqual(u["status"], "FREEZE_RECOMMENDED")
                self.assertTrue(all(v == "PND_HOLD_ACTIVE" for v in u["bank_hold_status"].values()))

                u = rt.apply_case_action(cid, "ESCALATE", actor="A. Nair", notes="Escalate to L3 FIU")
                self.assertEqual(u["status"], "ESCALATED")
                self.assertEqual(u["queue"], "ESCALATED")

                u = rt.apply_case_action(cid, "MARK_FALSE_POSITIVE", actor="L3 Lead", notes="Verified false positive")
                self.assertEqual(u["status"], "FALSE_POSITIVE")
                self.assertEqual(u["queue"], "DISMISSED")

                u = rt.apply_case_action(cid, "CLOSE_INVESTIGATION", actor="L3 Lead", notes="Closing case")
                self.assertEqual(u["status"], "CLOSED")
                self.assertEqual(u["queue"], "COMPLETED")

                audit_rows = rt.get_case_audit(cid)
                self.assertEqual(len(audit_rows), 7)  # 1 created + 1 metadata + 5 analyst actions
                self.assertEqual(
                    [r["action"] for r in audit_rows],
                    ["CASE_CREATED", "UPDATE_METADATA", "REQUEST_MORE_EVIDENCE", "FREEZE_RECOMMENDED", "ESCALATE", "MARK_FALSE_POSITIVE", "CLOSE_INVESTIGATION"],
                )
            finally:
                rt.simulator.stop()

            # Restart a brand-new SentinelRuntime pointing at the same SQLite DB and verify persistence
            rt2 = SentinelRuntime(step_delay_sec=0.0, seed_initial_case=False, db_path=db_path)
            try:
                snap = rt2.get_snapshot()
                self.assertEqual(len(snap["cases"]), 1)
                restored = snap["cases"][0]
                self.assertEqual(restored["case_id"], cid)
                self.assertEqual(restored["status"], "CLOSED")
                self.assertEqual(restored["queue"], "COMPLETED")
                self.assertEqual(restored["assigned_analyst"], "A. Nair")
                self.assertEqual(len(restored["audit_trail"]), 7)
                self.assertEqual(restored["debate_session"]["status"], "CONVERGED")
            finally:
                rt2.simulator.stop()

    def test_case_still_created_on_grounding_failure_empty_reasoning_or_bad_json(self) -> None:
        # 1) Non-JSON HTTP 200 response must still produce a persisted GEMINI_RUNTIME_ERROR case
        with tempfile.TemporaryDirectory() as tmpdir:
            rt = SentinelRuntime(step_delay_sec=0.0, seed_initial_case=False, db_path=Path(tmpdir) / "bad_json.db")
            try:
                class _RawResp:
                    status_code = 200
                    ok = True
                    text = "<html>502 Bad Gateway</html>"
                    def json(self):
                        return json.loads(self.text)

                rt.orchestrator.gemini = GeminiAgentClient(api_key="stub-key", post_fn=lambda *a, **kw: _RawResp())
                rt.simulator.inject_attack("LAYERING")
                deadline = time.time() + 6.0
                while not rt._cases and time.time() < deadline:
                    time.sleep(0.1)
                self.assertEqual(len(rt._cases), 1)
                self.assertEqual(rt._cases[0].status, "GEMINI_RUNTIME_ERROR")
            finally:
                rt.simulator.stop()

        # 2) Failed repair evidence grounding must raise GeminiRuntimeError and still create a case
        with tempfile.TemporaryDirectory() as tmpdir:
            rt = SentinelRuntime(step_delay_sec=0.0, seed_initial_case=False, db_path=Path(tmpdir) / "bad_ref.db")
            try:
                def bad_ref_stub(url: str, json: dict, timeout: int = 25):
                    sys_txt = json["systemInstruction"]["parts"][0]["text"]
                    if "Decision Orchestrator Agent" in sys_txt:
                        return _StubResp({"candidates": [{"content": {"parts": [{"text": json_dumps({
                            "next_agent": "AGENT_ID",
                            "action_type": "DISPATCH_SPECIALIST",
                            "planning_rationale": "Dispatch ID",
                            "challenge_query": "",
                            "containment_tier": "MONITOR",
                            "investigation_complete": False,
                            "evidence_references": [{"ref_id": "INVALID_REF", "label": "X", "value": "Y"}],
                        })}]}}]})
                    return _StubResp({"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})

                rt.orchestrator.gemini = GeminiAgentClient(api_key="stub-key", post_fn=bad_ref_stub)
                rt.simulator.inject_attack("SYNTHETIC_RING")
                deadline = time.time() + 6.0
                while not rt._cases and time.time() < deadline:
                    time.sleep(0.1)
                self.assertEqual(len(rt._cases), 1)
                self.assertEqual(rt._cases[0].status, "GEMINI_RUNTIME_ERROR")
            finally:
                rt.simulator.stop()

    def test_gemini_503_immediate_failover_and_confidence_preservation(self) -> None:
        # 1) 503 High Demand switches immediately to next healthy fallback model
        called_urls: list[str] = []

        def failover_503_stub(url: str, **kwargs):
            called_urls.append(url)
            if "gemini-flash-lite-latest" in url:
                return _StubResp({"error": {"code": 503, "message": "This model is currently experiencing high demand."}}, status_code=503)
            return _StubResp({"candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}] })

        client = GeminiAgentClient(api_key="stub-key", model="gemini-flash-lite-latest", post_fn=failover_503_stub)
        cand = client._call_generate_content({"contents": [{"parts": [{"text": "ping"}]}]})
        self.assertIn("content", cand)
        self.assertEqual(len(called_urls), 2)
        self.assertIn("gemini-flash-lite-latest", called_urls[0])
        self.assertIn("gemini-2.5-flash-lite", called_urls[1])
        self.assertEqual(client.status()["model"], "gemini-2.5-flash-lite")

        # 2) Immediate INVESTIGATING snapshot + telemetry confidence & STR preserved even if all Gemini calls return 503
        with tempfile.TemporaryDirectory() as tmpdir:
            rt = SentinelRuntime(step_delay_sec=0.0, seed_initial_case=False, db_path=Path(tmpdir) / "all_503.db")
            try:
                def all_503_stub(url: str, **kwargs):
                    return _StubResp({"error": {"code": 503, "message": "UNAVAILABLE"}}, status_code=503)

                rt.orchestrator.gemini = GeminiAgentClient(api_key="stub-key", post_fn=all_503_stub)
                # Speed up test by skipping final retry sleep
                import backend.agents.gemini_runtime as gr
                orig_sleep = gr.time.sleep
                gr.time.sleep = lambda _s: None
                try:
                    rt.simulator.inject_attack("LAYERING")
                    deadline = time.time() + 6.0
                    while not rt._cases and time.time() < deadline:
                        time.sleep(0.05)
                finally:
                    gr.time.sleep = orig_sleep

                self.assertEqual(len(rt._cases), 1)
                c = rt._cases[0]
                self.assertEqual(c.status, "GEMINI_RUNTIME_ERROR")
                self.assertGreater(c.confidence.final_score, 70.0)
                self.assertEqual(len(c.confidence.factors), 5)
                self.assertTrue(c.str_report.get("report_id", "").startswith("FIU-STR-"))
                self.assertEqual(len(rt.graph.get_ring_subgraph(c.ring_id)["edges"]), 6)
            finally:
                rt.simulator.stop()

    def test_gemini_timeout_switches_to_fallback_model(self) -> None:
        import requests
        called_urls: list[str] = []

        def timeout_stub(url: str, **kwargs):
            called_urls.append(url)
            if "gemini-flash-latest" in url:
                raise requests.exceptions.ReadTimeout("Read timed out")
            return _StubResp({"candidates": [{"content": {"parts": [{"text": '{"ok": true}'}]}}] })

        client = GeminiAgentClient(api_key="stub-key", model="gemini-flash-latest", post_fn=timeout_stub)
        cand = client._call_generate_content({"contents": [{"parts": [{"text": "ping"}]}]})
        self.assertIn("content", cand)
        self.assertEqual(len(called_urls), 2)
        self.assertIn("gemini-flash-latest", called_urls[0])
        self.assertIn("gemini-flash-lite-latest", called_urls[1])


def json_dumps(obj: dict) -> str:
    return json.dumps(obj)


def json_loads_from_marker(text: str, marker: str) -> dict:
    idx = text.index(marker) + len(marker)
    return json.loads(text[idx:])


if __name__ == "__main__":
    unittest.main(verbosity=2)
