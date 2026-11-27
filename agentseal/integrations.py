"""Framework Integrations, OpenTelemetry Exporter, and Privacy Auditor for AgentSeal (VAA v1.0).

Provides zero-dependency adapters for agent orchestration frameworks and observability pipelines:
1. `VAAToolGuard`: Framework-agnostic callable wrapper and LangChain/LangGraph-compatible callback
   handler (`wrap_callable`, `on_tool_start`, `on_tool_end`, `on_tool_error`) backed by either
   in-process `SealedAgentRuntime` or out-of-process `RemoteAttestationClient` / `RemoteSealedRuntime`.
2. `VAAOpenTelemetryExporter`: Zero-dependency OpenTelemetry JSON / OTLP span and event formatter
   emitting `gen_ai.vaa.*` semantic attributes.
3. `VAAPrivacyAuditor`: Cryptographic auditor verifying salted SHA-256 commitments (`sha256:<hex>`)
   over privacy-redacted PII arguments and tool outputs with selective per-action salt disclosure.
"""

from __future__ import annotations

import functools
import inspect
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from agentseal.agent import Agent
from agentseal.canonical import b64url_decode, canonicalize_json, verify_salted_commitment
from agentseal.runtime import SealedAgentRuntime, SealedExecutionResult
from agentseal.server import RemoteAttestationClient, RemoteSealedRuntime, VAAHttpError


_UNSET = object()


def _extract_spiffe_id_from_jwt(token: Optional[str]) -> Optional[str]:
    """Extracts `spiffe_id` from an unverified JWT payload segment for telemetry enrichment."""
    if not token or not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        spiffe = claims.get("spiffe_id")
        return str(spiffe) if spiffe else None
    except Exception:
        return None


def _coerce_json_safe_output(value: Any) -> Any:
    """Normalizes framework tool outputs (e.g., LangChain `ToolMessage`) into JCS-serializable values."""
    if hasattr(value, "content") and not isinstance(value, (dict, list, str, int, float, bool)):
        value = getattr(value, "content")
    try:
        canonicalize_json(value)
        return value
    except Exception:
        return str(value)


def _bind_callable_arguments(func: Callable[..., Any], args: tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Maps positional and keyword Python call arguments into a deterministic JSON-compatible dict."""
    sig = inspect.signature(func)
    bound = sig.bind(*args, **kwargs)
    bound.apply_defaults()
    normalized: Dict[str, Any] = {}
    for name, param in sig.parameters.items():
        if name not in bound.arguments:
            continue
        val = bound.arguments[name]
        if param.kind == inspect.Parameter.VAR_KEYWORD and isinstance(val, dict):
            normalized.update(val)
        elif param.kind == inspect.Parameter.VAR_POSITIONAL:
            if val:
                normalized[name] = list(val)
        else:
            normalized[name] = val
    return normalized


class VAAOpenTelemetryExporter:
    """Zero-dependency OpenTelemetry-compatible JSON span and event formatter for VAA v1.0.

    Emits standardized `gen_ai.vaa.*` semantic attributes:
    - `gen_ai.vaa.agent_id`
    - `gen_ai.vaa.spiffe_id`
    - `gen_ai.vaa.decision`
    - `gen_ai.vaa.risk_score`
    - `gen_ai.vaa.merkle_leaf_index`
    - `gen_ai.vaa.merkle_root`
    - `gen_ai.vaa.gate_overhead_us`
    """

    def __init__(
        self,
        *,
        service_name: str = "agentseal-vaa",
        trust_domain: str = "agentseal.local",
        sink: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.service_name = service_name
        self.trust_domain = trust_domain
        self.sink = sink
        self.spans: List[Dict[str, Any]] = []

    def resolve_spiffe_id(
        self,
        agent_id: str,
        *,
        spiffe_id: Optional[str] = None,
        token: Optional[str] = None,
    ) -> str:
        """Resolves the workload's SPIFFE ID from explicit value, `vaa+jwt` claims, or trust domain."""
        if spiffe_id:
            return spiffe_id
        from_jwt = _extract_spiffe_id_from_jwt(token)
        if from_jwt:
            return from_jwt
        if agent_id.startswith("spiffe://"):
            return agent_id
        clean = (agent_id or "unknown").strip().strip("/")
        return f"spiffe://{self.trust_domain}/agent/{clean}"

    def format_span(
        self,
        vaa_receipt: Optional[Dict[str, Any]] = None,
        *,
        agent_id: Optional[str] = None,
        spiffe_id: Optional[str] = None,
        token: Optional[str] = None,
        tool_name: Optional[str] = None,
        gate_overhead_us: float = 0.0,
        decision: Optional[str] = None,
        risk_score: Optional[float] = None,
        error: Optional[str] = None,
        start_time_unix_nano: Optional[int] = None,
        end_time_unix_nano: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Constructs a structured OpenTelemetry span dictionary with `gen_ai.vaa.*` attributes."""
        receipt_body: Dict[str, Any] = {}
        inclusion_proof: Dict[str, Any] = {}
        leaf_index: int = -1

        if isinstance(vaa_receipt, dict):
            receipt_body = vaa_receipt.get("receipt") or {}
            inclusion_proof = vaa_receipt.get("inclusion_proof") or {}
            if "log_leaf_index" in vaa_receipt and vaa_receipt["log_leaf_index"] is not None:
                leaf_index = int(vaa_receipt["log_leaf_index"])
            elif "leaf_index" in inclusion_proof and inclusion_proof["leaf_index"] is not None:
                leaf_index = int(inclusion_proof["leaf_index"])

        resolved_agent_id = str(agent_id or receipt_body.get("agent_id") or "unknown")
        resolved_spiffe_id = self.resolve_spiffe_id(
            resolved_agent_id,
            spiffe_id=spiffe_id,
            token=token,
        )
        resolved_tool = str(tool_name or receipt_body.get("tool_name") or "unknown_tool")
        resolved_decision = str(decision or receipt_body.get("decision") or ("DENY" if error else "ALLOW"))
        resolved_risk = float(
            risk_score if risk_score is not None else receipt_body.get("risk_score", 0.0)
        )
        merkle_root = str(inclusion_proof.get("root_hash") or "")
        overhead_rounded = round(float(gate_overhead_us), 2)

        now_ns = time.time_ns()
        end_ns = end_time_unix_nano if end_time_unix_nano is not None else now_ns
        start_ns = (
            start_time_unix_nano
            if start_time_unix_nano is not None
            else max(0, end_ns - int(overhead_rounded * 1_000))
        )

        attributes: Dict[str, Any] = {
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": resolved_tool,
            "gen_ai.vaa.version": "1.0",
            "gen_ai.vaa.agent_id": resolved_agent_id,
            "gen_ai.vaa.spiffe_id": resolved_spiffe_id,
            "gen_ai.vaa.decision": resolved_decision,
            "gen_ai.vaa.risk_score": resolved_risk,
            "gen_ai.vaa.merkle_leaf_index": leaf_index,
            "gen_ai.vaa.merkle_root": merkle_root,
            "gen_ai.vaa.gate_overhead_us": overhead_rounded,
        }
        if receipt_body.get("action_id"):
            attributes["gen_ai.vaa.action_id"] = str(receipt_body["action_id"])
        if receipt_body.get("action_hash"):
            attributes["gen_ai.vaa.action_hash"] = str(receipt_body["action_hash"])
        if receipt_body.get("manifest_hash"):
            attributes["gen_ai.vaa.manifest_hash"] = str(receipt_body["manifest_hash"])
        if receipt_body.get("risk_category"):
            attributes["gen_ai.vaa.risk_category"] = str(receipt_body["risk_category"])
        if receipt_body.get("classifier"):
            attributes["gen_ai.vaa.classifier"] = str(receipt_body["classifier"])
        if "post_trust_score" in receipt_body:
            attributes["gen_ai.vaa.post_trust_score"] = float(receipt_body["post_trust_score"])

        reason_msg = error or receipt_body.get("reason") or ""
        is_ok = resolved_decision == "ALLOW" and not error

        return {
            "trace_id": secrets.token_hex(16),
            "span_id": secrets.token_hex(8),
            "name": f"vaa.tool.{resolved_tool}",
            "kind": "SPAN_KIND_INTERNAL",
            "start_time_unix_nano": start_ns,
            "end_time_unix_nano": end_ns,
            "status": {
                "code": "STATUS_CODE_OK" if is_ok else "STATUS_CODE_ERROR",
                "message": "" if is_ok else str(reason_msg or resolved_decision),
            },
            "resource": {
                "service.name": self.service_name,
                "telemetry.sdk.name": "agentseal-vaa-otel",
                "telemetry.sdk.version": "1.0.0",
            },
            "attributes": attributes,
            "events": [
                {
                    "name": "gen_ai.vaa.attestation",
                    "time_unix_nano": end_ns,
                    "attributes": dict(attributes),
                }
            ],
        }

    def record_span(self, vaa_receipt: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        """Formats, appends, and optionally emits an OpenTelemetry span."""
        span = self.format_span(vaa_receipt, **kwargs)
        self.spans.append(span)
        if self.sink is not None:
            self.sink(span)
        return span

    def record_execution(
        self,
        result: SealedExecutionResult,
        *,
        agent: Optional[Agent] = None,
        spiffe_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Records an OpenTelemetry span directly from a `SealedExecutionResult`."""
        return self.record_span(
            result.vaa_receipt,
            agent_id=agent.agent_id if agent else None,
            spiffe_id=spiffe_id,
            token=agent.token if agent else None,
            tool_name=result.tool_name,
            gate_overhead_us=result.enforcement_overhead_us,
        )

    @staticmethod
    def _to_otlp_any_value(val: Any) -> Dict[str, Any]:
        if isinstance(val, bool):
            return {"boolValue": val}
        if isinstance(val, int):
            return {"intValue": str(val)}
        if isinstance(val, float):
            return {"doubleValue": val}
        return {"stringValue": str(val)}

    def export_otlp_payload(self) -> Dict[str, Any]:
        """Formats accumulated spans as a standard OTLP/HTTP JSON `resourceSpans` payload."""
        otlp_spans: List[Dict[str, Any]] = []
        for s in self.spans:
            otlp_spans.append(
                {
                    "traceId": s["trace_id"],
                    "spanId": s["span_id"],
                    "name": s["name"],
                    "kind": 1,
                    "startTimeUnixNano": str(s["start_time_unix_nano"]),
                    "endTimeUnixNano": str(s["end_time_unix_nano"]),
                    "attributes": [
                        {"key": k, "value": self._to_otlp_any_value(v)}
                        for k, v in s["attributes"].items()
                    ],
                    "status": s["status"],
                }
            )
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}},
                            {"key": "telemetry.sdk.name", "value": {"stringValue": "agentseal-vaa-otel"}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "agentseal.vaa", "version": "1.0.0"},
                            "spans": otlp_spans,
                        }
                    ],
                }
            ]
        }

    def export_json(self, *, indent: Optional[int] = None) -> str:
        """Exports all recorded spans as a JSON string."""
        return json.dumps(self.spans, indent=indent)

    def clear(self) -> None:
        """Clears the in-memory span buffer."""
        self.spans.clear()


@dataclass
class _InflightToolRun:
    tool_name: str
    signed_intent: Dict[str, Any]
    vaa_receipt: Dict[str, Any]
    gate_overhead_us: float
    start_ns: int


class VAAToolGuard:
    """Framework-agnostic tool wrapper and LangChain/LangGraph-compatible callback handler.

    Works seamlessly with either:
    - In-process `SealedAgentRuntime`
    - Out-of-process `RemoteAttestationClient` or `RemoteSealedRuntime`

    Enforces pre-execution cryptographic PoP + `BehavioralManifest` + risk classification
    BEFORE the underlying tool executes, guaranteeing zero tool side effects on denied calls.
    """

    def __init__(
        self,
        backend: SealedAgentRuntime | RemoteAttestationClient | RemoteSealedRuntime,
        agent: Agent,
        *,
        exporter: Optional[VAAOpenTelemetryExporter] = None,
    ) -> None:
        self.backend = backend
        self.agent = agent
        self.exporter = exporter

        # LangChain BaseCallbackHandler duck-typing flags so exceptions abort tool execution
        self.raise_error: bool = True
        self.ignore_tool: bool = False
        self.ignore_llm: bool = True
        self.ignore_chain: bool = True
        self.ignore_agent: bool = True

        self._inflight: Dict[str, _InflightToolRun] = {}
        self._inflight_order: List[str] = []
        self.receipts: List[Dict[str, Any]] = []
        self.last_receipt: Optional[Dict[str, Any]] = None

    def _gate_pre_execution(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> tuple[Dict[str, Any], Dict[str, Any], float]:
        """Signs `ActionIntent` and enforces pre-execution VAA policy via local or remote backend."""
        t0 = time.perf_counter()
        signed_intent = self.agent.create_signed_intent(tool_name, arguments)
        try:
            if isinstance(self.backend, SealedAgentRuntime):
                vaa_receipt = self.backend.engine.enforce_pre_execution(
                    self.agent, signed_intent, self.backend.ca
                )
            elif isinstance(self.backend, RemoteSealedRuntime):
                resp = self.backend.client.attest_pre_execution(self.agent, signed_intent)
                vaa_receipt = resp["vaa_receipt"]
            elif isinstance(self.backend, RemoteAttestationClient):
                resp = self.backend.attest_pre_execution(self.agent, signed_intent)
                vaa_receipt = resp["vaa_receipt"]
            else:
                raise TypeError(f"Unsupported VAAToolGuard backend: {type(self.backend).__name__}")
        except Exception as exc:
            overhead_us = (time.perf_counter() - t0) * 1e6
            if self.exporter is not None:
                forensic_receipt = exc.vaa_receipt if isinstance(exc, VAAHttpError) else None
                decision = (
                    exc.decision
                    if isinstance(exc, VAAHttpError) and exc.decision
                    else ("DENY_AND_REVOKE" if "revok" in str(exc).lower() or "blacklist" in str(exc).lower() else "DENY")
                )
                self.exporter.record_span(
                    forensic_receipt,
                    agent_id=self.agent.agent_id,
                    token=self.agent.token,
                    tool_name=tool_name,
                    gate_overhead_us=overhead_us,
                    decision=decision,
                    error=str(exc),
                )
            raise

        overhead_us = (time.perf_counter() - t0) * 1e6
        self.last_receipt = vaa_receipt
        self.receipts.append(vaa_receipt)
        return signed_intent, vaa_receipt, overhead_us

    def wrap_callable(
        self,
        func: Callable[..., Any],
        *,
        tool_name: Optional[str] = None,
    ) -> Callable[..., Any]:
        """Wraps any Python callable so VAA pre-execution attestation gates every invocation."""
        resolved_name = tool_name or func.__name__

        @functools.wraps(func)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            start_ns = time.time_ns()
            arguments = _bind_callable_arguments(func, args, kwargs)
            signed_intent, vaa_receipt, overhead_us = self._gate_pre_execution(resolved_name, arguments)

            # Execute wrapped callable ONLY after pre-execution gate succeeds
            output = func(*args, **kwargs)
            safe_output = _coerce_json_safe_output(output)
            self.agent.commit_executed_intent(signed_intent, safe_output, vaa_receipt=vaa_receipt)

            if self.exporter is not None:
                self.exporter.record_span(
                    vaa_receipt,
                    agent_id=self.agent.agent_id,
                    token=self.agent.token,
                    tool_name=resolved_name,
                    gate_overhead_us=overhead_us,
                    start_time_unix_nano=start_ns,
                    end_time_unix_nano=time.time_ns(),
                )
            return output

        return guarded

    @staticmethod
    def _parse_callback_arguments(
        input_str: Any,
        inputs: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if isinstance(inputs, dict):
            return dict(inputs)
        if isinstance(input_str, dict):
            return dict(input_str)
        if isinstance(input_str, str):
            stripped = input_str.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    pass
            return {"input": input_str} if input_str != "" else {}
        return {"input": str(input_str)}

    def on_tool_start(
        self,
        serialized: Optional[Dict[str, Any]],
        input_str: Any = "",
        *,
        run_id: Optional[Any] = None,
        parent_run_id: Optional[Any] = None,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """LangChain/LangGraph pre-execution hook; aborts before tool execution on policy violation."""
        del parent_run_id, tags, metadata
        tool_name = str((serialized or {}).get("name") or kwargs.get("name") or "unknown_tool")
        arguments = self._parse_callback_arguments(input_str, inputs)

        start_ns = time.time_ns()
        signed_intent, vaa_receipt, overhead_us = self._gate_pre_execution(tool_name, arguments)

        key = str(run_id) if run_id is not None else f"_anon_{len(self._inflight_order) + 1}"
        self._inflight[key] = _InflightToolRun(
            tool_name=tool_name,
            signed_intent=signed_intent,
            vaa_receipt=vaa_receipt,
            gate_overhead_us=overhead_us,
            start_ns=start_ns,
        )
        self._inflight_order.append(key)
        return vaa_receipt

    def on_tool_end(
        self,
        output: Any,
        *,
        run_id: Optional[Any] = None,
        parent_run_id: Optional[Any] = None,
        **kwargs: Any,
    ) -> Optional[Dict[str, Any]]:
        """LangChain/LangGraph post-execution hook; commits hash-chained receipt and emits OTel span."""
        del parent_run_id, kwargs
        run: Optional[_InflightToolRun] = None
        if run_id is not None and str(run_id) in self._inflight:
            key = str(run_id)
            run = self._inflight.pop(key)
            if key in self._inflight_order:
                self._inflight_order.remove(key)
        elif self._inflight_order:
            key = self._inflight_order.pop()
            run = self._inflight.pop(key, None)

        if run is None:
            return None

        safe_output = _coerce_json_safe_output(output)
        action_entry = self.agent.commit_executed_intent(
            run.signed_intent,
            safe_output,
            vaa_receipt=run.vaa_receipt,
        )
        if self.exporter is not None:
            self.exporter.record_span(
                run.vaa_receipt,
                agent_id=self.agent.agent_id,
                token=self.agent.token,
                tool_name=run.tool_name,
                gate_overhead_us=run.gate_overhead_us,
                start_time_unix_nano=run.start_ns,
                end_time_unix_nano=time.time_ns(),
            )
        return action_entry

    def on_tool_error(
        self,
        error: BaseException,
        *,
        run_id: Optional[Any] = None,
        parent_run_id: Optional[Any] = None,
        **kwargs: Any,
    ) -> None:
        """LangChain/LangGraph tool error cleanup hook."""
        del error, parent_run_id, kwargs
        if run_id is not None and str(run_id) in self._inflight:
            key = str(run_id)
            self._inflight.pop(key, None)
            if key in self._inflight_order:
                self._inflight_order.remove(key)


class VAAPrivacyAuditor:
    """Cryptographic auditor for verifying salted SHA-256 PII commitments (`sha256:<hex>`).

    Enables GDPR/HIPAA-compatible selective disclosure: raw sensitive tool arguments and
    outputs remain redacted in external audit logs (`{"_redacted": True, "commitment": ...}`),
    while an authorized auditor holding the action's salt can prove exact plaintext correspondence
    in constant time via `verify_salted_commitment`.
    """

    def __init__(self, salt_source: Optional[Agent | Dict[str, str]] = None) -> None:
        self._salt_source = salt_source

    def _resolve_vault(
        self,
        *,
        agent: Optional[Agent] = None,
        salt_vault: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        if salt_vault is not None:
            return salt_vault
        if agent is not None:
            return agent._commitment_salts
        if isinstance(self._salt_source, Agent):
            return self._salt_source._commitment_salts
        if isinstance(self._salt_source, dict):
            return self._salt_source
        return {}

    @staticmethod
    def export_salt_vault(agent: Agent) -> Dict[str, str]:
        """Exports a copy of an agent's private commitment salt vault for authorized audit."""
        return dict(agent._commitment_salts)

    @staticmethod
    def disclose_action_salt(agent: Agent, action_id: str, *, target: str = "arguments") -> str:
        """Selectively discloses ONLY the salt for one specific action (`arguments` or `result`)."""
        vault_key = action_id if target == "arguments" else f"{action_id}:result"
        if vault_key not in agent._commitment_salts:
            raise KeyError(f"No commitment salt found for key {vault_key!r}.")
        return agent._commitment_salts[vault_key]

    @staticmethod
    def verify_commitment(value: Any, salt: str, expected_commitment: str) -> bool:
        """Verifies a salted SHA-256 commitment in constant time (`verify_salted_commitment`)."""
        return verify_salted_commitment(value, salt, expected_commitment)

    @staticmethod
    def verify_salted_commitment(value: Any, salt: str, expected_commitment: str) -> bool:
        """Alias delegating directly to `agentseal.canonical.verify_salted_commitment`."""
        return verify_salted_commitment(value, salt, expected_commitment)

    def verify_arguments_commitment(
        self,
        entry: Dict[str, Any],
        candidate_arguments: Dict[str, Any],
        *,
        salt: Optional[str] = None,
        agent: Optional[Agent] = None,
        salt_vault: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Verifies `candidate_arguments` against a redacted log entry's `arguments_commitment`."""
        action_id = str(entry.get("action_id") or "")
        expected = entry.get("arguments_commitment")
        if not expected and isinstance(entry.get("arguments"), dict):
            expected = entry["arguments"].get("commitment")
        if not expected or not isinstance(expected, str):
            return False

        resolved_salt = salt
        if resolved_salt is None:
            vault = self._resolve_vault(agent=agent, salt_vault=salt_vault)
            resolved_salt = vault.get(action_id)
        if not resolved_salt:
            return False

        return verify_salted_commitment(candidate_arguments, resolved_salt, expected)

    def verify_result_commitment(
        self,
        entry: Dict[str, Any],
        candidate_result: Any,
        *,
        salt: Optional[str] = None,
        agent: Optional[Agent] = None,
        salt_vault: Optional[Dict[str, str]] = None,
    ) -> bool:
        """Verifies `candidate_result` against a redacted log entry's `result_commitment`."""
        action_id = str(entry.get("action_id") or "")
        expected = entry.get("result_commitment")
        if not expected and isinstance(entry.get("result"), dict):
            expected = entry["result"].get("commitment")
        if not expected or not isinstance(expected, str):
            return False

        resolved_salt = salt
        if resolved_salt is None:
            vault = self._resolve_vault(agent=agent, salt_vault=salt_vault)
            resolved_salt = vault.get(f"{action_id}:result")
        if not resolved_salt:
            return False

        return verify_salted_commitment({"result": candidate_result}, resolved_salt, expected)

    def audit_redacted_entry(
        self,
        entry: Dict[str, Any],
        *,
        candidate_arguments: Optional[Dict[str, Any]] = None,
        candidate_result: Any = _UNSET,
        agent: Optional[Agent] = None,
        salt_vault: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Audits a redacted log entry for PII non-exposure and salted commitment integrity."""
        args_field = entry.get("arguments")
        res_field = entry.get("result")
        args_redacted = isinstance(args_field, dict) and args_field.get("_redacted") is True
        res_redacted = isinstance(res_field, dict) and res_field.get("_redacted") is True

        args_ok: Optional[bool] = None
        if candidate_arguments is not None:
            args_ok = self.verify_arguments_commitment(
                entry, candidate_arguments, agent=agent, salt_vault=salt_vault
            )

        res_ok: Optional[bool] = None
        if candidate_result is not _UNSET:
            res_ok = self.verify_result_commitment(
                entry, candidate_result, agent=agent, salt_vault=salt_vault
            )

        checks = [c for c in (args_ok, res_ok) if c is not None]
        overall_valid = bool(args_redacted and all(checks)) if checks else bool(args_redacted)

        return {
            "action_id": entry.get("action_id"),
            "arguments_redacted": args_redacted,
            "result_redacted": res_redacted,
            "arguments_verified": args_ok,
            "result_verified": res_ok,
            "valid": overall_valid,
        }
