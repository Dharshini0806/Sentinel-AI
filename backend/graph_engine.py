"""Temporal Cross-Bank Multi-DiGraph Engine for Mule Network Detection.

Operates strictly on Zero-PII BlindTransactionEvents. Computes real-time graph
metrics: cross-bank hop chains, hop latency, pass-through velocity, fan-in/out
ratios, smurfing threshold clusters, and cross-bank blind device collisions.
"""

from __future__ import annotations

from collections import defaultdict
import threading
from typing import Any

from backend.models import BlindTransactionEvent


class TemporalGraphEngine:
    """In-memory temporal cross-bank graph with deterministic anomaly pre-screening."""

    def __init__(self, max_events: int = 1200) -> None:
        self._lock = threading.RLock()
        self._max_events = max_events
        self._events: list[BlindTransactionEvent] = []
        self._by_tx_token: dict[str, BlindTransactionEvent] = {}
        self._out_edges: dict[str, list[BlindTransactionEvent]] = defaultdict(list)
        self._in_edges: dict[str, list[BlindTransactionEvent]] = defaultdict(list)
        self._node_meta: dict[str, dict[str, Any]] = {}
        self._device_to_accounts: dict[str, set[str]] = defaultdict(set)
        self._pan_to_accounts: dict[str, set[str]] = defaultdict(set)
        self._investigated_rings: set[str] = set()

    def ingest(self, event: BlindTransactionEvent) -> dict[str, Any] | None:
        """Ingests a blind event and returns a pre-screener trigger if anomalous."""
        with self._lock:
            self._events.append(event)
            self._by_tx_token[event.tx_token] = event
            self._out_edges[event.src_acct_token].append(event)
            self._in_edges[event.dst_acct_token].append(event)

            self._node_meta[event.src_acct_token] = {
                "acct_token": event.src_acct_token,
                "bank_id": event.src_bank_id,
                "account_age_days": event.src_account_age_days,
                "dormant_days": event.src_dormant_days,
                "kyc_tier": event.src_kyc_tier,
                "device_token": event.device_token,
                "pan_token": event.pan_token,
                "is_merchant_mcc": False,
                "scenario_tag": event.scenario_tag,
                "ring_id": event.ring_id,
            }
            existing_dst = self._node_meta.get(event.dst_acct_token, {})
            self._node_meta[event.dst_acct_token] = {
                "acct_token": event.dst_acct_token,
                "bank_id": event.dst_bank_id,
                "account_age_days": event.dst_account_age_days,
                "dormant_days": event.dst_dormant_days,
                "kyc_tier": event.dst_kyc_tier,
                "device_token": existing_dst.get("device_token", ""),
                "pan_token": existing_dst.get("pan_token", ""),
                "is_merchant_mcc": event.is_merchant_mcc,
                "scenario_tag": event.scenario_tag if event.scenario_tag != "NORMAL" else existing_dst.get("scenario_tag", "NORMAL"),
                "ring_id": event.ring_id or existing_dst.get("ring_id"),
            }

            self._device_to_accounts[event.device_token].add(event.src_acct_token)
            self._pan_to_accounts[event.pan_token].add(event.src_acct_token)

            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events :]

            return self._evaluate_trigger(event)

    def _evaluate_trigger(self, event: BlindTransactionEvent) -> dict[str, Any] | None:
        """Checks if an attack ring or anomalous subgraph has crossed investigation threshold."""
        if not event.ring_id:
            return None
        if event.ring_id in self._investigated_rings:
            return None

        ring_events = [e for e in self._events if e.ring_id == event.ring_id]
        # Wait until the ring has full multi-bank topology (including cashout/exit hops) before triggering
        min_edges = 10 if event.scenario_tag == "SMURFING" else (6 if event.scenario_tag in ("LAYERING", "SYNTHETIC_RING") else 4)
        if len(ring_events) < min_edges:
            return None

        self._investigated_rings.add(event.ring_id)
        dominant_signal = {
            "LAYERING": "RAPID_CROSS_BANK_HOP",
            "SMURFING": "THRESHOLD_EVASION_FAN_IN",
            "SYNTHETIC_RING": "CROSS_BANK_DEVICE_COLLISION",
        }.get(event.scenario_tag, "MULTI_SIGNAL_ANOMALY")

        return {
            "ring_id": event.ring_id,
            "scenario_tag": event.scenario_tag,
            "dominant_signal": dominant_signal,
            "trigger_tx_token": event.tx_token,
            "edge_count": len(ring_events),
        }

    def get_recent_events(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in reversed(self._events[-limit:])]

    def get_ring_subgraph(self, ring_id: str | None = None) -> dict[str, Any]:
        """Returns enriched nodes, highlighted edges (layering/smurfing/circular/fan), and cycles."""
        with self._lock:
            if ring_id:
                edges = sorted([e for e in self._events if e.ring_id == ring_id], key=lambda x: x.timestamp_ms)
            else:
                edges = sorted(self._events[-45:], key=lambda x: x.timestamp_ms)

            node_ids: set[str] = set()
            for e in edges:
                node_ids.add(e.src_acct_token)
                node_ids.add(e.dst_acct_token)

            # Compute centrality and cycles over this edge slice
            centrality_map: dict[str, dict[str, Any]] = {}
            cycle_nodes: set[str] = set()
            cycle_edge_pairs: set[tuple[str, str]] = set()
            cycles_out: list[dict[str, Any]] = []

            if ring_id:
                cent_res = self.calculate_centrality(ring_id)
                for idx_c, item in enumerate(cent_res.get("node_centrality", [])):
                    centrality_map[item["acct_token"]] = {**item, "rank": idx_c + 1}
                cyc_res = self.detect_cycles(ring_id)
                cycles_out = cyc_res.get("cycles", [])
            else:
                # Lightweight cycle check on recent edges too
                adj_tmp: dict[str, list[str]] = defaultdict(list)
                for e in edges:
                    if e.dst_acct_token not in adj_tmp[e.src_acct_token]:
                        adj_tmp[e.src_acct_token].append(e.dst_acct_token)
                for e in edges:
                    if e.src_acct_token in adj_tmp.get(e.dst_acct_token, []):
                        cycles_out.append({"hop_length": 2, "account_cycle": [e.src_acct_token, e.dst_acct_token, e.src_acct_token]})

            for cyc in cycles_out:
                acct_cyc = cyc.get("account_cycle", [])
                for i in range(len(acct_cyc) - 1):
                    cycle_nodes.add(acct_cyc[i])
                    cycle_edge_pairs.add((acct_cyc[i], acct_cyc[i + 1]))

            # Compute subgraph-local in/out degrees & volumes
            sub_in: dict[str, list[BlindTransactionEvent]] = defaultdict(list)
            sub_out: dict[str, list[BlindTransactionEvent]] = defaultdict(list)
            for e in edges:
                sub_out[e.src_acct_token].append(e)
                sub_in[e.dst_acct_token].append(e)

            # Identify shared devices within this subgraph
            dev_to_accts: dict[str, set[str]] = defaultdict(set)
            for e in edges:
                dev_to_accts[e.device_token].add(e.src_acct_token)
            collision_accts = {a for accts in dev_to_accts.values() if len(accts) >= 2 for a in accts}

            primary_chain = self._extract_primary_chain(edges)
            primary_chain_txs = {c["tx_token"] for c in primary_chain}

            enriched_edges = []
            layering_cnt = 0
            smurfing_cnt = 0
            circular_cnt = 0

            for idx_e, e in enumerate(edges):
                is_smurf = (45000 <= e.amount_inr < 50000) or e.scenario_tag == "SMURFING"
                is_circular = (e.src_acct_token, e.dst_acct_token) in cycle_edge_pairs
                is_layering = (
                    e.scenario_tag == "LAYERING"
                    or (e.scenario_tag != "NORMAL" and e.src_bank_id != e.dst_bank_id and not is_smurf and not is_circular)
                )
                is_suspicious = e.scenario_tag != "NORMAL" or e.tx_token in primary_chain_txs or is_smurf or is_circular
                if is_layering:
                    layering_cnt += 1
                if is_smurf:
                    smurfing_cnt += 1
                if is_circular:
                    circular_cnt += 1

                d = e.to_dict()
                d.update(
                    {
                        "hop_index": idx_e + 1,
                        "is_suspicious_path": is_suspicious,
                        "is_layering": is_layering,
                        "is_smurfing": is_smurf,
                        "is_circular": is_circular,
                        "on_primary_chain": e.tx_token in primary_chain_txs,
                    }
                )
                enriched_edges.append(d)

            nodes = []
            fan_in_hubs: list[str] = []
            fan_out_hubs: list[str] = []

            for nid in sorted(node_ids):
                meta = self._node_meta.get(nid, {"acct_token": nid, "bank_id": "UNKNOWN"})
                in_list = sub_in.get(nid, [])
                out_list = sub_out.get(nid, [])
                in_deg = len(in_list)
                out_deg = len(out_list)
                in_vol = sum(x.amount_inr for x in in_list)
                out_vol = sum(x.amount_inr for x in out_list)
                pass_through = round((out_vol / in_vol) * 100, 1) if in_vol > 0 else 0.0
                cent = centrality_map.get(nid, {})
                bc = cent.get("betweenness_centrality", 0.0)
                fan_in_hub = in_deg >= 3
                fan_out_hub = out_deg >= 2
                if fan_in_hub:
                    fan_in_hubs.append(nid)
                if fan_out_hub:
                    fan_out_hubs.append(nid)
                in_cycle = nid in cycle_nodes
                is_smurf_node = any(45000 <= x.amount_inr < 50000 or x.scenario_tag == "SMURFING" for x in in_list + out_list)
                is_layer_node = any(x.scenario_tag == "LAYERING" for x in in_list + out_list)
                role = self._infer_node_role(meta, in_deg, out_deg, pass_through)

                # Deterministic node-level risk heuristic for visual halo & inspector
                if meta.get("scenario_tag", "NORMAL") == "NORMAL" and not is_smurf_node and not in_cycle:
                    node_risk = 12.0
                else:
                    node_risk = min(
                        99.0,
                        round(
                            38.0
                            + (pass_through * 0.25)
                            + (18.0 if in_cycle else 0.0)
                            + (15.0 if fan_in_hub or fan_out_hub else 0.0)
                            + (14.0 if nid in collision_accts else 0.0)
                            + (10.0 if meta.get("account_age_days", 999) <= 21 else 0.0),
                            1,
                        ),
                    )

                nodes.append(
                    {
                        **meta,
                        "in_degree": in_deg,
                        "out_degree": out_deg,
                        "total_degree": in_deg + out_deg,
                        "in_volume_inr": round(in_vol, 2),
                        "out_volume_inr": round(out_vol, 2),
                        "pass_through_pct": min(pass_through, 100.0),
                        "betweenness_centrality": bc,
                        "centrality_rank": cent.get("rank"),
                        "fan_in_hub": fan_in_hub,
                        "fan_out_hub": fan_out_hub,
                        "in_cycle": in_cycle,
                        "is_smurf_participant": is_smurf_node,
                        "is_layering_participant": is_layer_node,
                        "device_collision": nid in collision_accts,
                        "node_risk_score": node_risk,
                        "risk_role": role,
                    }
                )

            return {
                "ring_id": ring_id,
                "nodes": nodes,
                "edges": enriched_edges,
                "highlights": {
                    "layering_edge_count": layering_cnt,
                    "smurfing_edge_count": smurfing_cnt,
                    "circular_edge_count": circular_cnt,
                    "fan_in_hubs": fan_in_hubs,
                    "fan_out_hubs": fan_out_hubs,
                    "cycle_count": len(cycles_out),
                    "cycles": cycles_out,
                },
            }

    def get_node_details(self, acct_token: str, ring_id: str | None = None) -> dict[str, Any]:
        """Returns comprehensive node intelligence: Risk, Bank, History, Centrality, Connected Suspects."""
        with self._lock:
            from backend.privacy_gateway import BANK_BY_ID

            sub = self.get_ring_subgraph(ring_id)
            node_obj = next((n for n in sub["nodes"] if n["acct_token"] == acct_token), None)
            if not node_obj:
                # Fallback to global profile
                prof = self.get_customer_profile(acct_token)
                if not prof.get("found"):
                    return {"found": False, "acct_token": acct_token}
                node_obj = {
                    **prof,
                    "in_degree": prof["in_tx_count"],
                    "out_degree": prof["out_tx_count"],
                    "total_degree": prof["in_tx_count"] + prof["out_tx_count"],
                    "betweenness_centrality": 0.0,
                    "centrality_rank": None,
                    "fan_in_hub": prof["in_tx_count"] >= 3,
                    "fan_out_hub": prof["out_tx_count"] >= 2,
                    "in_cycle": False,
                    "device_collision": False,
                    "node_risk_score": 15.0,
                    "risk_role": "NORMAL",
                }

            bank_id = node_obj.get("bank_id", "UNKNOWN")
            bank_info = BANK_BY_ID.get(bank_id)
            history = self.fetch_bank_history(acct_token=acct_token, limit=30)

            # Build connected suspicious accounts list
            connected_map: dict[str, dict[str, Any]] = {}
            relevant_edges = [
                e for e in self._events
                if (not ring_id or e.ring_id == ring_id)
                and (e.src_acct_token == acct_token or e.dst_acct_token == acct_token)
            ]
            for e in relevant_edges:
                is_out = e.src_acct_token == acct_token
                peer_tok = e.dst_acct_token if is_out else e.src_acct_token
                peer_bank = e.dst_bank_id if is_out else e.src_bank_id
                peer_meta = self._node_meta.get(peer_tok, {})
                is_susp = e.scenario_tag != "NORMAL" or peer_meta.get("scenario_tag", "NORMAL") != "NORMAL"
                key = f"{peer_tok}:{'OUT' if is_out else 'IN'}"
                if key not in connected_map:
                    connected_map[key] = {
                        "acct_token": peer_tok,
                        "bank_id": peer_bank,
                        "direction": "OUTBOUND" if is_out else "INBOUND",
                        "total_amount_inr": 0.0,
                        "tx_count": 0,
                        "rails": [],
                        "scenario_tag": e.scenario_tag,
                        "suspicious": is_susp,
                        "sample_tx_token": e.tx_token,
                    }
                entry = connected_map[key]
                entry["total_amount_inr"] = round(entry["total_amount_inr"] + e.amount_inr, 2)
                entry["tx_count"] += 1
                if e.rail not in entry["rails"]:
                    entry["rails"].append(e.rail)

            connected = sorted(
                connected_map.values(),
                key=lambda x: (x["suspicious"], x["total_amount_inr"]),
                reverse=True,
            )

            return {
                "found": True,
                "acct_token": acct_token,
                "ring_id": ring_id or node_obj.get("ring_id"),
                "risk": {
                    "node_risk_score": node_obj.get("node_risk_score", 0.0),
                    "risk_role": node_obj.get("risk_role", "NORMAL"),
                    "pass_through_pct": node_obj.get("pass_through_pct", 0.0),
                    "fan_in_hub": node_obj.get("fan_in_hub", False),
                    "fan_out_hub": node_obj.get("fan_out_hub", False),
                    "in_cycle": node_obj.get("in_cycle", False),
                    "device_collision": node_obj.get("device_collision", False),
                    "is_smurf_participant": node_obj.get("is_smurf_participant", False),
                    "is_layering_participant": node_obj.get("is_layering_participant", False),
                },
                "bank": {
                    "bank_id": bank_id,
                    "bank_name": bank_info.name if bank_info else bank_id,
                    "short_code": bank_info.short_code if bank_info else bank_id,
                    "region": bank_info.region if bank_info else "India",
                    "account_age_days": node_obj.get("account_age_days"),
                    "dormant_days": node_obj.get("dormant_days", 0),
                    "kyc_tier": node_obj.get("kyc_tier"),
                    "device_token": node_obj.get("device_token", ""),
                },
                "history": history["transactions"],
                "centrality": {
                    "betweenness_centrality": node_obj.get("betweenness_centrality", 0.0),
                    "centrality_rank": node_obj.get("centrality_rank"),
                    "total_nodes": len(sub["nodes"]),
                    "in_degree": node_obj.get("in_degree", 0),
                    "out_degree": node_obj.get("out_degree", 0),
                    "total_degree": node_obj.get("total_degree", 0),
                    "in_volume_inr": node_obj.get("in_volume_inr", 0.0),
                    "out_volume_inr": node_obj.get("out_volume_inr", 0.0),
                },
                "connected_suspicious_accounts": connected,
            }

    @staticmethod
    def _infer_node_role(meta: dict[str, Any], in_deg: int, out_deg: int, pass_through: float) -> str:
        if meta.get("scenario_tag", "NORMAL") == "NORMAL":
            return "NORMAL"
        if in_deg == 0 and out_deg > 0:
            return "ORIGIN_VICTIM_OR_FEEDER"
        if in_deg > 0 and out_deg == 0:
            return "CASHOUT_CONSOLIDATOR"
        if pass_through >= 70.0:
            return "PASS_THROUGH_MULE"
        return "INTERMEDIATE_MULE"

    def compute_ring_forensics(self, ring_id: str) -> dict[str, Any]:
        """Computes deterministic graph, velocity, structuring, and identity metrics for agents."""
        with self._lock:
            edges = sorted([e for e in self._events if e.ring_id == ring_id], key=lambda x: x.timestamp_ms)
            if not edges:
                return {"ring_id": ring_id, "edge_count": 0}

            accounts: set[str] = set()
            banks: set[str] = set()
            total_volume = 0.0
            cross_bank_edges = 0
            rails_used: list[str] = []
            smurf_txs: list[BlindTransactionEvent] = []
            off_peak_txs: list[BlindTransactionEvent] = []
            device_clusters: dict[str, set[str]] = defaultdict(set)
            pan_clusters: dict[str, set[str]] = defaultdict(set)

            for e in edges:
                accounts.add(e.src_acct_token)
                accounts.add(e.dst_acct_token)
                banks.add(e.src_bank_id)
                banks.add(e.dst_bank_id)
                total_volume += e.amount_inr
                if e.src_bank_id != e.dst_bank_id:
                    cross_bank_edges += 1
                if e.rail not in rails_used:
                    rails_used.append(e.rail)
                if 45000 <= e.amount_inr < 50000:
                    smurf_txs.append(e)
                # Detect simulated odd-hour / rapid burst flag
                if e.scenario_tag in ("LAYERING", "SMURFING", "SYNTHETIC_RING"):
                    off_peak_txs.append(e)
                device_clusters[e.device_token].add(e.src_acct_token)
                pan_clusters[e.pan_token].add(e.src_acct_token)

            # Calculate global cross-bank device collisions involving ring accounts
            shared_devices: list[dict[str, Any]] = []
            for dev_tok, acct_set in self._device_to_accounts.items():
                ring_overlap = acct_set.intersection(accounts)
                if ring_overlap and len(acct_set) >= 2:
                    shared_banks = sorted(
                        {self._node_meta[a]["bank_id"] for a in acct_set if a in self._node_meta}
                    )
                    if len(shared_banks) >= 2 or len(acct_set) >= 3:
                        shared_devices.append(
                            {
                                "device_token": dev_tok,
                                "account_tokens": sorted(acct_set),
                                "banks": shared_banks,
                                "collision_count": len(acct_set),
                            }
                        )

            shared_pans: list[dict[str, Any]] = []
            for pan_tok, acct_set in self._pan_to_accounts.items():
                ring_overlap = acct_set.intersection(accounts)
                if ring_overlap and len(acct_set) >= 2:
                    shared_banks = sorted(
                        {self._node_meta[a]["bank_id"] for a in acct_set if a in self._node_meta}
                    )
                    if len(shared_banks) >= 2:
                        shared_pans.append(
                            {
                                "pan_token": pan_tok,
                                "account_tokens": sorted(acct_set),
                                "banks": shared_banks,
                                "collision_count": len(acct_set),
                            }
                        )

            # Compute pass-through metrics per intermediate node
            pass_through_nodes: list[dict[str, Any]] = []
            fan_in_max = 0
            fan_out_max = 0
            fresh_kyc_accounts: list[dict[str, Any]] = []
            dormant_reactivated: list[dict[str, Any]] = []

            for acct in sorted(accounts):
                meta = self._node_meta.get(acct, {})
                ring_in = [e for e in edges if e.dst_acct_token == acct]
                ring_out = [e for e in edges if e.src_acct_token == acct]
                fan_in_max = max(fan_in_max, len(ring_in))
                fan_out_max = max(fan_out_max, len(ring_out))
                in_amt = sum(e.amount_inr for e in ring_in)
                out_amt = sum(e.amount_inr for e in ring_out)
                if in_amt > 0 and out_amt > 0:
                    ratio = round((out_amt / in_amt) * 100, 1)
                    first_in = min(e.timestamp_ms for e in ring_in)
                    first_out = min(e.timestamp_ms for e in ring_out)
                    hold_sec = max(1, round((first_out - first_in) / 1000.0, 1))
                    pass_through_nodes.append(
                        {
                            "acct_token": acct,
                            "bank_id": meta.get("bank_id"),
                            "in_inr": round(in_amt, 2),
                            "out_inr": round(out_amt, 2),
                            "pass_through_pct": min(ratio, 100.0),
                            "hold_duration_sec": hold_sec,
                        }
                    )
                if meta.get("account_age_days", 999) <= 21:
                    fresh_kyc_accounts.append(
                        {
                            "acct_token": acct,
                            "bank_id": meta.get("bank_id"),
                            "account_age_days": meta.get("account_age_days"),
                            "kyc_tier": meta.get("kyc_tier"),
                        }
                    )
                if meta.get("dormant_days", 0) >= 180:
                    dormant_reactivated.append(
                        {
                            "acct_token": acct,
                            "bank_id": meta.get("bank_id"),
                            "dormant_days": meta.get("dormant_days"),
                        }
                    )

            duration_sec = max(
                1.0, round((edges[-1].timestamp_ms - edges[0].timestamp_ms) / 1000.0, 1)
            )
            avg_pass_through = (
                round(
                    sum(n["pass_through_pct"] for n in pass_through_nodes) / len(pass_through_nodes),
                    1,
                )
                if pass_through_nodes
                else 0.0
            )
            min_hop_latency_sec = min(
                [n["hold_duration_sec"] for n in pass_through_nodes] or [duration_sec]
            )

            # Longest / representative money-flow chain via BFS over chronological edges
            chain_path = self._extract_primary_chain(edges)

            # Unique primary exposure (origin outflow or total funnel inflow)
            root_accounts = [
                a for a in accounts if any(e.src_acct_token == a for e in edges) and not any(e.dst_acct_token == a for e in edges)
            ]
            if root_accounts:
                unique_exposure = sum(e.amount_inr for e in edges if e.src_acct_token in root_accounts)
            else:
                unique_exposure = max(e.amount_inr for e in edges)

            return {
                "ring_id": ring_id,
                "scenario_tag": edges[0].scenario_tag,
                "edge_count": len(edges),
                "account_count": len(accounts),
                "bank_count": len(banks),
                "banks": sorted(banks),
                "cross_bank_edges": cross_bank_edges,
                "rails_used": rails_used,
                "total_hop_volume_inr": round(total_volume, 2),
                "unique_exposure_inr": round(unique_exposure, 2),
                "ring_duration_sec": duration_sec,
                "min_hop_latency_sec": min_hop_latency_sec,
                "avg_pass_through_pct": avg_pass_through,
                "fan_in_max": fan_in_max,
                "fan_out_max": fan_out_max,
                "smurf_tx_count": len(smurf_txs),
                "smurf_tx_tokens": [e.tx_token for e in smurf_txs[:6]],
                "shared_devices": shared_devices,
                "shared_pans": shared_pans,
                "fresh_kyc_accounts": fresh_kyc_accounts,
                "dormant_reactivated": dormant_reactivated,
                "pass_through_nodes": pass_through_nodes,
                "primary_chain": chain_path,
                "merchant_mcc_count": sum(1 for e in edges if e.is_merchant_mcc),
                "sample_tx_tokens": [e.tx_token for e in edges[:6]],
                "edges": [e.to_dict() for e in edges],
            }

    @staticmethod
    def _extract_primary_chain(edges: list[BlindTransactionEvent]) -> list[dict[str, Any]]:
        """Extracts a clean chronological path for visual and agent citation."""
        if not edges:
            return []
        chain = [edges[0]]
        curr = edges[0].dst_acct_token
        visited = {edges[0].src_acct_token, curr}
        for e in edges[1:]:
            if e.src_acct_token == curr and e.dst_acct_token not in visited:
                chain.append(e)
                visited.add(e.dst_acct_token)
                curr = e.dst_acct_token
        return [
            {
                "tx_token": e.tx_token,
                "from_acct": e.src_acct_token,
                "from_bank": e.src_bank_id,
                "to_acct": e.dst_acct_token,
                "to_bank": e.dst_bank_id,
                "rail": e.rail,
                "amount_inr": e.amount_inr,
                "timestamp_ms": e.timestamp_ms,
            }
            for e in chain
        ]

    def summary_stats(self) -> dict[str, Any]:
        with self._lock:
            total_vol = sum(e.amount_inr for e in self._events)
            cross_bank = sum(1 for e in self._events if e.src_bank_id != e.dst_bank_id)
            return {
                "total_events": len(self._events),
                "total_volume_inr": round(total_vol, 2),
                "cross_bank_events": cross_bank,
                "active_nodes": len(self._node_meta),
                "unique_devices_tracked": len(self._device_to_accounts),
            }

    # --- Deterministic Tool Primitives (called by Gemini tools, never computed by LLM) ---

    def search_transactions(
        self,
        *,
        ring_id: str | None = None,
        bank_id: str | None = None,
        acct_token: str | None = None,
        rail: str | None = None,
        min_amount_inr: float | None = None,
        max_amount_inr: float | None = None,
        limit: int = 25,
    ) -> list[dict[str, Any]]:
        with self._lock:
            matches = []
            for e in reversed(self._events):
                if ring_id and e.ring_id != ring_id:
                    continue
                if bank_id and e.src_bank_id != bank_id and e.dst_bank_id != bank_id:
                    continue
                if acct_token and e.src_acct_token != acct_token and e.dst_acct_token != acct_token:
                    continue
                if rail and e.rail.upper() != rail.upper():
                    continue
                if min_amount_inr is not None and e.amount_inr < float(min_amount_inr):
                    continue
                if max_amount_inr is not None and e.amount_inr > float(max_amount_inr):
                    continue
                matches.append(e.to_dict())
                if len(matches) >= limit:
                    break
            return matches

    def get_customer_profile(self, acct_token: str) -> dict[str, Any]:
        """Returns Zero-PII behavioral & KYC profile for an account token."""
        with self._lock:
            meta = self._node_meta.get(acct_token)
            if not meta:
                return {"acct_token": acct_token, "found": False}
            in_ev = self._in_edges.get(acct_token, [])
            out_ev = self._out_edges.get(acct_token, [])
            in_vol = sum(x.amount_inr for x in in_ev)
            out_vol = sum(x.amount_inr for x in out_ev)
            pt = round((out_vol / in_vol) * 100, 1) if in_vol > 0 else 0.0
            return {
                "found": True,
                "acct_token": acct_token,
                "bank_id": meta.get("bank_id"),
                "kyc_tier": meta.get("kyc_tier"),
                "account_age_days": meta.get("account_age_days"),
                "dormant_days": meta.get("dormant_days"),
                "is_merchant_mcc": meta.get("is_merchant_mcc", False),
                "device_token": meta.get("device_token", ""),
                "pan_token": meta.get("pan_token", ""),
                "in_tx_count": len(in_ev),
                "out_tx_count": len(out_ev),
                "in_volume_inr": round(in_vol, 2),
                "out_volume_inr": round(out_vol, 2),
                "pass_through_pct": min(pt, 100.0),
            }

    def fetch_bank_history(
        self,
        *,
        bank_id: str | None = None,
        acct_token: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Fetches chronological blind transaction history for a bank node or account."""
        txs = self.search_transactions(bank_id=bank_id, acct_token=acct_token, limit=limit)
        txs_chrono = list(reversed(txs))
        rails: dict[str, int] = defaultdict(int)
        for t in txs_chrono:
            rails[t["rail"]] += 1
        return {
            "bank_id": bank_id,
            "acct_token": acct_token,
            "tx_count": len(txs_chrono),
            "total_volume_inr": round(sum(t["amount_inr"] for t in txs_chrono), 2),
            "rail_distribution": dict(rails),
            "transactions": txs_chrono,
        }

    def lookup_device_token(
        self,
        *,
        device_token: str | None = None,
        ring_id: str | None = None,
    ) -> dict[str, Any]:
        """Resolves cross-bank accounts linked by the same blind device_token."""
        with self._lock:
            if device_token:
                accts = sorted(self._device_to_accounts.get(device_token, set()))
                details = [
                    {
                        "acct_token": a,
                        "bank_id": self._node_meta.get(a, {}).get("bank_id"),
                        "account_age_days": self._node_meta.get(a, {}).get("account_age_days"),
                        "kyc_tier": self._node_meta.get(a, {}).get("kyc_tier"),
                    }
                    for a in accts
                ]
                banks = sorted({d["bank_id"] for d in details if d["bank_id"]})
                return {
                    "device_token": device_token,
                    "collision_count": len(details),
                    "distinct_banks": banks,
                    "cross_bank_collision": len(banks) >= 2,
                    "linked_accounts": details,
                }

            # If ring_id provided without specific device_token, return all collisions touching the ring
            forensics = self.compute_ring_forensics(ring_id) if ring_id else {}
            return {
                "ring_id": ring_id,
                "shared_devices": forensics.get("shared_devices", []),
                "collision_count": len(forensics.get("shared_devices", [])),
            }

    def calculate_centrality(self, ring_id: str) -> dict[str, Any]:
        """Computes exact directed degree & Brandes betweenness centrality in Python."""
        with self._lock:
            edges = [e for e in self._events if e.ring_id == ring_id]
            if not edges:
                return {"ring_id": ring_id, "nodes": [], "top_bridge_node": None}

            nodes = sorted({e.src_acct_token for e in edges} | {e.dst_acct_token for e in edges})
            adj: dict[str, list[str]] = {n: [] for n in nodes}
            in_deg: dict[str, int] = {n: 0 for n in nodes}
            out_deg: dict[str, int] = {n: 0 for n in nodes}
            for e in edges:
                if e.dst_acct_token not in adj[e.src_acct_token]:
                    adj[e.src_acct_token].append(e.dst_acct_token)
                out_deg[e.src_acct_token] += 1
                in_deg[e.dst_acct_token] += 1

            # Brandes unweighted directed betweenness centrality
            betweenness: dict[str, float] = {n: 0.0 for n in nodes}
            for s in nodes:
                stack: list[str] = []
                pred: dict[str, list[str]] = {w: [] for w in nodes}
                sigma: dict[str, float] = {w: 0.0 for w in nodes}
                dist: dict[str, int] = {w: -1 for w in nodes}
                sigma[s] = 1.0
                dist[s] = 0
                queue = [s]
                while queue:
                    v = queue.pop(0)
                    stack.append(v)
                    for w in adj[v]:
                        if dist[w] < 0:
                            queue.append(w)
                            dist[w] = dist[v] + 1
                        if dist[w] == dist[v] + 1:
                            sigma[w] += sigma[v]
                            pred[w].append(v)
                delta: dict[str, float] = {w: 0.0 for w in nodes}
                while stack:
                    w = stack.pop()
                    for v in pred[w]:
                        if sigma[w] > 0:
                            delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
                    if w != s:
                        betweenness[w] += delta[w]

            denom = max(1, (len(nodes) - 1) * (len(nodes) - 2))
            metrics = []
            for n in nodes:
                meta = self._node_meta.get(n, {})
                norm_bc = round(betweenness[n] / denom, 4)
                metrics.append(
                    {
                        "acct_token": n,
                        "bank_id": meta.get("bank_id"),
                        "in_degree": in_deg[n],
                        "out_degree": out_deg[n],
                        "total_degree": in_deg[n] + out_deg[n],
                        "betweenness_centrality": norm_bc,
                    }
                )
            metrics.sort(key=lambda x: (x["betweenness_centrality"], x["total_degree"]), reverse=True)
            return {
                "ring_id": ring_id,
                "node_count": len(nodes),
                "max_fan_in": max(in_deg.values()),
                "max_fan_out": max(out_deg.values()),
                "top_bridge_node": metrics[0] if metrics else None,
                "node_centrality": metrics,
            }

    def detect_cycles(self, ring_id: str) -> dict[str, Any]:
        """Detects directed money-laundering cycles & cross-bank round-trips via DFS."""
        with self._lock:
            edges = [e for e in self._events if e.ring_id == ring_id]
            if not edges:
                return {"ring_id": ring_id, "cycle_count": 0, "cycles": []}

            nodes = sorted({e.src_acct_token for e in edges} | {e.dst_acct_token for e in edges})
            adj: dict[str, list[str]] = {n: [] for n in nodes}
            for e in edges:
                if e.dst_acct_token not in adj[e.src_acct_token]:
                    adj[e.src_acct_token].append(e.dst_acct_token)

            cycles: list[list[str]] = []
            seen_canonical: set[tuple[str, ...]] = set()

            def dfs(start: str, curr: str, path: list[str], visited: set[str]) -> None:
                if len(cycles) >= 12 or len(path) > 7:
                    return
                for nxt in adj[curr]:
                    if nxt == start and len(path) >= 2:
                        cyc = list(path) + [start]
                        # Canonicalize by smallest node rotation
                        min_idx = min(range(len(path)), key=lambda i: path[i])
                        canon = tuple(path[min_idx:] + path[:min_idx])
                        if canon not in seen_canonical:
                            seen_canonical.add(canon)
                            cycles.append(cyc)
                    elif nxt not in visited:
                        visited.add(nxt)
                        path.append(nxt)
                        dfs(start, nxt, path, visited)
                        path.pop()
                        visited.remove(nxt)

            for s in nodes:
                dfs(s, s, [s], {s})

            formatted = [
                {
                    "hop_length": len(c) - 1,
                    "account_cycle": c,
                    "banks_traversed": [self._node_meta.get(a, {}).get("bank_id") for a in c[:-1]],
                }
                for c in cycles
            ]
            return {
                "ring_id": ring_id,
                "cycle_count": len(formatted),
                "has_round_trip_loop": len(formatted) > 0,
                "cycles": formatted,
            }
