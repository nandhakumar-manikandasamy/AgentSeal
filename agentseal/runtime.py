"""Pre-Execution Sealed Agent Runtime (`@seal_tool` SDK Middleware).

Provides a drop-in Python Policy Enforcement Point (PEP) ensuring that every tool
invocation by an autonomous LLM agent is:
1. Cryptographically signed as a pre-execution `ActionIntent` (Ed25519 + RFC 8785 JCS).
2. Verified against the CA `vaa+jwt` PoP SVID, `BehavioralManifest`, and tiered risk judges
   BEFORE the underlying Python tool function executes a single instruction.
3. Countersigned post-execution and anchored in an RFC 9162 Merkle Transparency Log.
"""

from __future__ import annotations

import functools
import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from agentseal.agent import Agent
from agentseal.attestation import (
    AIRiskClassifier,
    AttestationViolationError,
    BehavioralAttestationEngine,
    BehavioralManifest,
    RiskTier,
    ToolConstraint,
)
from agentseal.ca import CertificationAuthority
from agentseal.transparency import MerkleTransparencyLog


@dataclass
class SealedExecutionResult:
    """Verified output and cryptographic provenance receipt from a sealed tool invocation."""

    tool_name: str
    output: Any
    trust_score: float
    enforcement_overhead_us: float
    action_entry: Dict[str, Any]
    vaa_receipt: Dict[str, Any]


class SealedAgentRuntime:
    """High-level SDK runtime wiring CA, Pre-Execution PEP, Tool Registry, and Merkle Log."""

    def __init__(
        self,
        *,
        ca: Optional[CertificationAuthority] = None,
        manifest: Optional[BehavioralManifest] = None,
        classifier: Optional[AIRiskClassifier] = None,
        semantic_judge: Optional[AIRiskClassifier] = None,
        transparency_log: Optional[MerkleTransparencyLog] = None,
    ) -> None:
        self.ca = ca or CertificationAuthority()
        self.transparency_log = transparency_log or MerkleTransparencyLog()
        self._tools: Dict[str, Callable[..., Any]] = {}
        self._tool_descriptions: Dict[str, Dict[str, Any]] = {}

        self.manifest = manifest or BehavioralManifest(allowed_tools=set())
        self.engine = BehavioralAttestationEngine(
            self.manifest,
            classifier=classifier,
            semantic_judge=semantic_judge,
            transparency_log=self.transparency_log,
        )

    def register_tool(
        self,
        func: Callable[..., Any],
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
        allow_in_manifest: bool = True,
        constraint: Optional[ToolConstraint] = None,
    ) -> Callable[..., Any]:
        """Registers a Python function in the runtime's protected tool registry."""
        tool_name = name or func.__name__
        sig = inspect.signature(func)
        doc = (description or inspect.getdoc(func) or "").strip()

        params_schema: Dict[str, Any] = {}
        required_params = []
        for param_name, param in sig.parameters.items():
            ann = param.annotation
            json_type = "string"
            if ann in (int, "int"):
                json_type = "integer"
            elif ann in (float, "float"):
                json_type = "number"
            elif ann in (bool, "bool"):
                json_type = "boolean"
            elif ann in (dict, "dict", Dict):
                json_type = "object"
            elif ann in (list, "list"):
                json_type = "array"
            params_schema[param_name] = {"type": json_type}
            if param.default is inspect.Parameter.empty:
                required_params.append(param_name)

        self._tools[tool_name] = func
        self._tool_descriptions[tool_name] = {
            "name": tool_name,
            "description": doc,
            "parameters": {
                "type": "object",
                "properties": params_schema,
                "required": required_params,
            },
        }
        if allow_in_manifest:
            self.manifest.allowed_tools.add(tool_name)
        if constraint is not None:
            self.manifest.tool_constraints[tool_name] = constraint
        return func

    def seal_tool(
        self,
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
        allow_in_manifest: bool = True,
        risk_tier: RiskTier = RiskTier.LOW,
        constraint: Optional[ToolConstraint] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator registering a tool and requiring an authenticated `Agent` on direct calls."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            effective_constraint = constraint or ToolConstraint(risk_tier=risk_tier)
            tool_name = name or func.__name__
            self.register_tool(
                func,
                name=tool_name,
                description=description,
                allow_in_manifest=allow_in_manifest,
                constraint=effective_constraint,
            )

            @functools.wraps(func)
            def guarded_wrapper(*, agent: Agent, **kwargs: Any) -> SealedExecutionResult:
                return self.invoke_tool(agent, tool_name, kwargs)

            return guarded_wrapper

        return decorator

    def get_gemini_function_declarations(self) -> list[Dict[str, Any]]:
        """Exports registered tools in Google Gemini `functionDeclarations` schema format."""
        return [dict(schema) for _, schema in sorted(self._tool_descriptions.items())]

    def get_tool_registry_schema(self) -> list[Dict[str, Any]]:
        """Returns deterministic sorted tool schemas for VAA registry hash pinning."""
        return self.get_gemini_function_declarations()

    def enroll_agent(
        self,
        agent: Agent,
        *,
        pin_registry: bool = True,
        pin_system_prompt: bool = False,
        lifetime_seconds: int = 3600,
    ) -> str:
        """Enrolls an agent with PoP, pins tool-registry integrity hashes, and issues its SVID."""
        if pin_registry:
            reg_hash = agent.pin_tool_registry(self.get_tool_registry_schema())
            self.manifest.expected_tool_registry_hash = reg_hash
        if pin_system_prompt:
            self.manifest.expected_system_prompt_hash = agent.system_prompt_hash

        ticket = self.ca.create_enrollment_ticket(agent.agent_id)
        return agent.authenticate(
            self.ca,
            enrollment_ticket=ticket,
            manifest_hash=self.manifest.manifest_hash(),
            scopes=sorted(self.manifest.allowed_tools),
            lifetime_seconds=lifetime_seconds,
        )

    def invoke_tool(
        self,
        agent: Agent,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> SealedExecutionResult:
        """Executes a tool ONLY AFTER passing pre-execution VAA cryptographic & behavioral gates."""
        t0 = time.perf_counter()
        signed_intent = agent.create_signed_intent(tool_name, arguments)

        # PRE-EXECUTION GATE: Raises CAException / LogChainException / AttestationViolationError BEFORE side effects!
        vaa_receipt = self.engine.enforce_pre_execution(agent, signed_intent, self.ca)
        t_gate = time.perf_counter()
        overhead_us = (t_gate - t0) * 1e6

        if tool_name not in self._tools:
            raise AttestationViolationError(f"Tool '{tool_name}' is not registered in runtime.")

        # Execute the underlying tool ONLY after pre-execution gate returns ALLOW
        output = self._tools[tool_name](**arguments)

        # Finalize executed action entry in the agent's hash-chained log
        action_entry = agent.commit_executed_intent(signed_intent, output, vaa_receipt=vaa_receipt)
        trust_score = self.engine.get_trust_score(agent.agent_id)

        return SealedExecutionResult(
            tool_name=tool_name,
            output=output,
            trust_score=trust_score,
            enforcement_overhead_us=overhead_us,
            action_entry=action_entry,
            vaa_receipt=vaa_receipt,
        )
