"""Real Gemini Multi-Agent Runtime: Tool Calling + Strict Structured JSON Outputs.

No hardcoded reasoning or simulated fallback narratives. Every planning step
and specialist finding is produced by Gemini and grounded against the shared
InvestigationBlackboard.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable

import requests

from backend.agents.blackboard import InvestigationBlackboard
from backend.agents.debate import DEBATE_ARGUMENT_OUTPUT_SCHEMA, DebateArgument, DebateSession
from backend.agents.tools import execute_agent_tool
from backend.models import AgentSpec, EvidenceCitation


class GeminiConfigError(RuntimeError):
    """Raised when GEMINI_API_KEY is not configured."""


class GeminiRuntimeError(RuntimeError):
    """Raised when Gemini API returns an error or invalid structured output."""


def _load_dotenv_key() -> str:
    env_path = Path(__file__).resolve().parent.parent.parent / ".env"
    if not env_path.exists():
        return ""
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
            return v.strip().strip('"').strip("'")
    return ""


def to_gemini_response_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Converts JSON Schema to Gemini v1beta OpenAPI-subset responseSchema."""
    out: dict[str, Any] = {}
    if "type" in schema:
        t = str(schema["type"]).upper()
        out["type"] = t
    if "description" in schema:
        out["description"] = schema["description"]
    if "enum" in schema:
        out["enum"] = list(schema["enum"])
    if "properties" in schema and isinstance(schema["properties"], dict):
        out["properties"] = {
            k: to_gemini_response_schema(v) for k, v in schema["properties"].items()
        }
    if "required" in schema:
        out["required"] = list(schema["required"])
    if "items" in schema and isinstance(schema["items"], dict):
        out["items"] = to_gemini_response_schema(schema["items"])
    return out


def to_function_declarations(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Converts AgentSpec tools into Gemini functionDeclarations."""
    decls = []
    for t in tools:
        decl: dict[str, Any] = {
            "name": t["name"],
            "description": t["description"],
        }
        params = t.get("parameters", {})
        if isinstance(params, dict) and params.get("properties"):
            decl["parameters"] = to_gemini_response_schema(params)
        decls.append(decl)
    return decls


def validate_required_fields(payload: dict[str, Any], schema: dict[str, Any]) -> None:
    missing = [k for k in schema.get("required", []) if k not in payload]
    if missing:
        raise GeminiRuntimeError(f"Structured output missing required fields: {missing}")


class GeminiAgentClient:
    """Executes Sentinel AI agents using Gemini generateContent + structured JSON."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        post_fn: Callable[..., Any] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._explicit_empty = api_key is not None and not api_key.strip()
        self._runtime_api_key = (api_key or "").strip()
        self._runtime_model = (model or "").strip()
        self._post_fn = post_fn
        self._is_real_http = post_fn is None
        self._thread_local = threading.local()
        self._last_request_ts = 0.0

    def _get_session(self) -> requests.Session:
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            self._thread_local.session = sess
        return sess

    def set_config(self, api_key: str, model: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._runtime_api_key = api_key.strip()
            self._explicit_empty = not bool(self._runtime_api_key)
            if model and model.strip():
                self._runtime_model = model.strip()
            return self.status()

    FALLBACK_MODELS: tuple[str, ...] = (
        "gemini-flash-lite-latest",
        "gemini-2.5-flash-lite",
        "gemini-2.5-flash",
        "gemini-flash-latest",
        "gemini-3-flash-preview",
        "gemini-3.1-flash-lite-preview",
    )

    def _resolve_key_and_model(self) -> tuple[str, str, str]:
        with self._lock:
            model = self._runtime_model or os.getenv("GEMINI_MODEL", "gemini-flash-lite-latest").strip() or "gemini-flash-lite-latest"
            if self._explicit_empty:
                return "", model, "none"
            if self._runtime_api_key:
                return self._runtime_api_key, model, "runtime"
            env_key = os.getenv("GEMINI_API_KEY", "").strip() or os.getenv("GOOGLE_API_KEY", "").strip()
            if env_key:
                return env_key, model, "env"
            dotenv_key = _load_dotenv_key()
            if dotenv_key:
                return dotenv_key, model, "dotenv"
            return "", model, "none"

    @staticmethod
    def _env_or_dotenv_key() -> str:
        return (
            os.getenv("GEMINI_API_KEY", "").strip()
            or os.getenv("GOOGLE_API_KEY", "").strip()
            or _load_dotenv_key()
        )

    @staticmethod
    def _build_request(api_key: str, model: str, body: dict[str, Any], real_http: bool) -> tuple[str, dict[str, Any]]:
        # Key goes in a header, NOT in the URL: new AQ.* authorization keys are rejected
        # (401 ACCESS_TOKEN_TYPE_UNSUPPORTED) when sent as ?key=, and a URL key leaks into logs.
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        kwargs: dict[str, Any] = {"json": body, "timeout": 45}
        if real_http:
            kwargs["headers"] = {"Content-Type": "application/json", "x-goog-api-key": api_key}
        return url, kwargs

    def status(self) -> dict[str, Any]:
        key, model, source = self._resolve_key_and_model()
        return {
            "configured": bool(key),
            "model": model,
            "source": source,
        }

    def _call_generate_content(self, body: dict[str, Any]) -> dict[str, Any]:
        api_key, model, _src = self._resolve_key_and_model()
        if not api_key:
            raise GeminiConfigError(
                "GEMINI_API_KEY is required for Phase 2 real multi-agent reasoning. "
                "Set GEMINI_API_KEY in environment or configure it via the Gemini Engine modal."
            )
        url, post_kwargs = self._build_request(api_key, model, body, self._is_real_http)
        key_source = _src
        fell_back_key = False
        tried_models: set[str] = {model}
        resp = None
        last_status = 0
        last_detail = ""
        for attempt in range(12):
            if self._is_real_http:
                with self._lock:
                    now = time.monotonic()
                    elapsed = now - self._last_request_ts
                    if elapsed < 0.25:
                        time.sleep(0.25 - elapsed)
                    self._last_request_ts = time.monotonic()
            try:
                post_callable = self._get_session().post if self._is_real_http else self._post_fn
                resp = post_callable(url, **post_kwargs)
            except requests.exceptions.Timeout as exc:
                next_model = next((m for m in self.FALLBACK_MODELS if m not in tried_models), None)
                if next_model:
                    print(f"[gemini] model '{model}' timed out; switching to '{next_model}'", flush=True)
                    model = next_model
                    tried_models.add(model)
                    url, post_kwargs = self._build_request(api_key, model, body, self._is_real_http)
                    continue
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                safe_msg = str(exc).replace(api_key, "***")
                raise GeminiRuntimeError(f"Gemini HTTP request failed: {safe_msg}") from exc
            except requests.exceptions.RequestException as exc:
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                safe_msg = str(exc).replace(api_key, "***")
                raise GeminiRuntimeError(f"Gemini HTTP request failed: {safe_msg}") from exc
            except Exception as exc:
                safe_msg = str(exc).replace(api_key, "***")
                raise GeminiRuntimeError(f"Gemini HTTP request failed: {safe_msg}") from exc

            status_code = getattr(resp, "status_code", 0)
            if getattr(resp, "ok", False):
                break

            detail = getattr(resp, "text", "")[:500].replace(api_key, "***")
            last_status = status_code
            last_detail = detail
            is_daily_quota = (
                status_code == 429
                and any(tok in detail for tok in ("PerDay", "per day", "FreeTier", "limit: 20"))
            )
            # Auto-recovery 1: 404, 503 (overloaded), or daily quota 429 -> switch immediately to next healthy fallback model
            if status_code in (404, 503) or is_daily_quota:
                next_model = next((m for m in self.FALLBACK_MODELS if m not in tried_models), None)
                if next_model:
                    reason = (
                        "404 not found"
                        if status_code == 404
                        else ("503 high demand" if status_code == 503 else "429 daily quota exhausted")
                    )
                    print(f"[gemini] model '{model}' {reason}; switching to '{next_model}'", flush=True)
                    # Permanently update runtime model on 404/daily quota/503 from a slower default,
                    # but prefer keeping fast lite models as the base instead of getting stuck on heavy models.
                    if status_code in (404,) or is_daily_quota or "lite" in next_model:
                        with self._lock:
                            self._runtime_model = next_model
                    model = next_model
                    tried_models.add(model)
                    url, post_kwargs = self._build_request(api_key, model, body, self._is_real_http)
                    continue

            if status_code in (429, 503) and attempt < 8:
                match = re.search(r"retry(?:Delay| in)\s*[:\"]*\s*([0-9]+(?:\.[0-9]+)?)s", detail, re.IGNORECASE)
                delay = float(match.group(1)) + 0.5 if match else (2.0 * (attempt + 1))
                delay = max(1.5, min(delay, 12.0))
                time.sleep(delay)
                continue
            # Auto-recovery 2: a key pasted into the popup (runtime) is rejected -> use the Render env key.
            if status_code in (400, 401, 403) and key_source == "runtime" and not fell_back_key:
                env_key = self._env_or_dotenv_key()
                if env_key and env_key != api_key:
                    print(f"[gemini] runtime key rejected ({status_code}); falling back to environment key", flush=True)
                    with self._lock:
                        self._runtime_api_key = ""
                        self._explicit_empty = False
                    api_key, key_source, fell_back_key = env_key, "env", True
                    url, post_kwargs = self._build_request(api_key, model, body, self._is_real_http)
                    continue
            print("===== GEMINI ERROR =====")
            print("MODEL:", model)
            print("URL:", url)
            print("KEY_SOURCE:", key_source, "KEY_PREFIX:", api_key[:3] + "...", "LEN:", len(api_key))
            print("STATUS:", status_code)
            print("BODY:", detail)
            print("========================")
            raise GeminiRuntimeError(f"Gemini API error ({status_code or 'unknown'}): {detail}")

        if resp is None or not getattr(resp, "ok", False):
            raise GeminiRuntimeError(f"Gemini API error ({last_status or 'unknown'}): {last_detail}")

        try:
            data = resp.json()
        except ValueError as exc:
            snippet = getattr(resp, "text", "")[:300].replace(api_key, "***")
            raise GeminiRuntimeError(f"Gemini returned non-JSON response: {snippet}") from exc
        candidates = data.get("candidates") or []
        if not candidates:
            raise GeminiRuntimeError(f"Gemini returned no candidates: {data}")
        return candidates[0]

    @staticmethod
    def _extract_json_text(candidate: dict[str, Any]) -> dict[str, Any]:
        parts = (candidate.get("content") or {}).get("parts") or []
        text_chunks = [p.get("text", "") for p in parts if isinstance(p, dict) and "text" in p]
        raw = "".join(text_chunks).strip()
        if raw.startswith("```"):
            lines = raw.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            raw = "\n".join(lines).strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise GeminiRuntimeError(f"Gemini did not return valid JSON: {raw[:300]}") from exc
        if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict):
            parsed = parsed[0]
        if not isinstance(parsed, dict):
            raise GeminiRuntimeError(f"Gemini returned unexpected JSON type ({type(parsed).__name__}): {raw[:300]}")
        return parsed

    def run_orchestrator_plan(
        self,
        spec: AgentSpec,
        blackboard: InvestigationBlackboard,
    ) -> tuple[dict[str, Any], list[EvidenceCitation]]:
        """Calls Gemini as the Decision Orchestrator to dynamically plan the next step."""
        ctx = blackboard.to_prompt_context()
        system_text = f"{spec.system_prompt}\n\nGoal: {spec.goal}"
        user_prompt = (
            "Inspect the current Investigation Blackboard JSON below and decide the next dynamic step.\n"
            "You MUST choose valid ref_id strings from valid_evidence_catalog in evidence_references.\n\n"
            f"BLACKBOARD_STATE:\n{json.dumps(ctx)}"
        )
        body = {
            "systemInstruction": {"parts": [{"text": system_text}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
                "responseSchema": to_gemini_response_schema(spec.output_schema),
            },
        }
        candidate = self._call_generate_content(body)
        parsed = self._extract_json_text(candidate)
        validate_required_fields(parsed, spec.output_schema)
        citations = self._ground_with_repair(
            system_text=system_text,
            original_contents=body["contents"],
            candidate=candidate,
            parsed=parsed,
            schema=spec.output_schema,
            blackboard=blackboard,
        )
        return parsed, citations

    def run_specialist_agent(
        self,
        spec: AgentSpec,
        blackboard: InvestigationBlackboard,
        *,
        task_instruction: str,
        on_tool_call: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> tuple[dict[str, Any], list[EvidenceCitation], list[dict[str, Any]]]:
        """Executes a specialist agent: Gemini tool calling -> deterministic tool runs -> Gemini structured JSON."""
        ctx = blackboard.to_prompt_context()
        system_text = f"{spec.system_prompt}\n\nGoal: {spec.goal}"
        contents: list[dict[str, Any]] = [
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            f"TASK_INSTRUCTION: {task_instruction}\n\n"
                            "First invoke your forensic tools to inspect real evidence on the Blackboard. "
                            "Then provide structured JSON citing exact ref_ids from valid_evidence_catalog.\n\n"
                            f"BLACKBOARD_STATE:\n{json.dumps(ctx)}"
                        )
                    }
                ],
            }
        ]

        tool_logs: list[dict[str, Any]] = []
        decls = to_function_declarations(spec.tools)

        # Phase A: Mandatory Gemini Tool-Calling Turn (mode=ANY forces parallel forensic tool invocations before synthesis)
        for turn_idx in range(1):
            fc_mode = "ANY"
            tool_body = {
                "systemInstruction": {"parts": [{"text": system_text}]},
                "contents": contents,
                "tools": [{"functionDeclarations": decls}],
                "toolConfig": {"functionCallingConfig": {"mode": fc_mode}},
                "generationConfig": {"temperature": 0.1},
            }
            cand = self._call_generate_content(tool_body)
            model_content = cand.get("content") or {}
            parts = model_content.get("parts") or []
            fn_calls = [p["functionCall"] for p in parts if isinstance(p, dict) and isinstance(p.get("functionCall"), dict)]
            if not fn_calls:
                break

            contents.append({"role": "model", "parts": parts})
            fn_responses = []
            for fc in fn_calls:
                t_name = str(fc.get("name", ""))
                t_args = fc.get("args") or {}
                try:
                    t_result = execute_agent_tool(t_name, t_args, blackboard)
                except ValueError as exc:
                    t_result = {"error": str(exc)}
                blackboard.record_tool_observation(spec.agent_id, t_name, t_result)
                tool_logs.append({"tool_name": t_name, "args": t_args, "result": t_result})
                if on_tool_call:
                    on_tool_call(spec.agent_id, t_name, t_result)
                fn_responses.append(
                    {
                        "functionResponse": {
                            "name": t_name,
                            "response": {"result": t_result},
                        }
                    }
                )
            contents.append({"role": "user", "parts": fn_responses})

        if decls and not tool_logs:
            raise GeminiRuntimeError(
                f"{spec.agent_id} produced zero tool calls; Gemini must invoke forensic tools and reason only from tool outputs."
            )

        # Phase B: Structured JSON Synthesis strictly from tool outputs
        contents.append(
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            "Now return your final forensic assessment strictly as JSON matching the required schema. "
                            "Reason ONLY from the functionResponse tool outputs above—never calculate metrics yourself. "
                            "Include >=1 valid ref_id from valid_evidence_catalog in evidence_references."
                        )
                    }
                ],
            }
        )
        json_body = {
            "systemInstruction": {"parts": [{"text": system_text}]},
            "contents": contents,
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
                "responseSchema": to_gemini_response_schema(spec.output_schema),
            },
        }
        final_cand = self._call_generate_content(json_body)
        parsed = self._extract_json_text(final_cand)
        validate_required_fields(parsed, spec.output_schema)
        citations = self._ground_with_repair(
            system_text=system_text,
            original_contents=contents,
            candidate=final_cand,
            parsed=parsed,
            schema=spec.output_schema,
            blackboard=blackboard,
        )
        return parsed, citations, tool_logs

    def run_debate_argument(
        self,
        spec: AgentSpec,
        blackboard: InvestigationBlackboard,
        debate_session: DebateSession,
        *,
        round_num: int = 1,
        stance_hint: str | None = None,
    ) -> DebateArgument:
        """Invokes Gemini for an agent's structured debate submission (claim, evidence, confidence, reasoning)."""
        ctx = blackboard.to_prompt_context()
        system_text = (
            f"{spec.system_prompt}\n\nGoal: {spec.goal}\n\n"
            "You are participating in a formal multi-agent DebateSession. Submit your claim, grounded evidence, "
            "confidence (0-100), reasoning, and stance strictly as JSON."
        )
        user_prompt = (
            f"DEBATE_TOPIC: {debate_session.topic}\n"
            f"ROUND: {round_num}\n"
            f"{f'SUGGESTED_STANCE: {stance_hint}' if stance_hint else ''}\n"
            "Inspect the Blackboard & prior debate submissions below. Cite exact ref_id values from "
            "valid_evidence_catalog in `evidence`.\n\n"
            f"BLACKBOARD_STATE:\n{json.dumps(ctx)}\n\n"
            f"CURRENT_DEBATE_SUBMISSIONS:\n{json.dumps(debate_session.to_dict()['submissions'])}"
        )
        body = {
            "systemInstruction": {"parts": [{"text": system_text}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.15,
                "responseMimeType": "application/json",
                "responseSchema": to_gemini_response_schema(DEBATE_ARGUMENT_OUTPUT_SCHEMA),
            },
        }
        candidate = self._call_generate_content(body)
        parsed = self._extract_json_text(candidate)
        validate_required_fields(parsed, DEBATE_ARGUMENT_OUTPUT_SCHEMA)
        grounded_evidence = self._ground_with_repair(
            system_text=system_text,
            original_contents=body["contents"],
            candidate=candidate,
            parsed=parsed,
            schema=DEBATE_ARGUMENT_OUTPUT_SCHEMA,
            blackboard=blackboard,
            evidence_key="evidence",
        )
        return debate_session.submit_argument(
            agent_id=spec.agent_id,
            agent_name=spec.name,
            claim=parsed["claim"],
            evidence=grounded_evidence,
            confidence=float(parsed["confidence"]),
            reasoning=parsed["reasoning"],
            stance=parsed.get("stance", "SUPPORT_FRAUD"),
            round_num=round_num,
        )

    def _ground_with_repair(
        self,
        *,
        system_text: str,
        original_contents: list[dict[str, Any]],
        candidate: dict[str, Any],
        parsed: dict[str, Any],
        schema: dict[str, Any],
        blackboard: InvestigationBlackboard,
        evidence_key: str = "evidence_references",
    ) -> list[EvidenceCitation]:
        try:
            return blackboard.verify_evidence_references(parsed.get(evidence_key))
        except ValueError:
            # Ask Gemini once to cite exact ref_ids from valid_evidence_catalog
            repair_contents = list(original_contents) + [
                {"role": "model", "parts": candidate.get("content", {}).get("parts", [])},
                {
                    "role": "user",
                    "parts": [
                        {
                            "text": (
                                f"Your previous JSON did not include a valid ref_id from valid_evidence_catalog in `{evidence_key}`. "
                                f"Re-emit the exact JSON with {evidence_key}[].ref_id copied verbatim from "
                                f"valid_evidence_catalog:\n{json.dumps(blackboard.available_evidence_catalog())}"
                            )
                        }
                    ],
                },
            ]
            repair_body = {
                "systemInstruction": {"parts": [{"text": system_text}]},
                "contents": repair_contents,
                "generationConfig": {
                    "temperature": 0.0,
                    "responseMimeType": "application/json",
                    "responseSchema": to_gemini_response_schema(schema),
                },
            }
            repaired_cand = self._call_generate_content(repair_body)
            repaired_json = self._extract_json_text(repaired_cand)
            validate_required_fields(repaired_json, schema)
            parsed.update(repaired_json)
            try:
                return blackboard.verify_evidence_references(parsed.get(evidence_key))
            except ValueError as exc:
                raise GeminiRuntimeError(str(exc)) from exc
