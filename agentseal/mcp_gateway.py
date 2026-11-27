"""Model Context Protocol (MCP) JSON-RPC 2.0 Pre-Execution Security Gateway (VAA v1.0).

Wraps any MCP tool server with:
1. Cryptographic `_meta.vaa` Proof-of-Possession intent verification on `tools/call`.
2. Pre-execution `BehavioralManifest` + Tiered Semantic Judge enforcement BEFORE tool execution.
3. MCP Tool-Poisoning / Rug-Pull Detection via canonical `tools/list` schema hash pinning.
4. Countersigned VAA execution receipts and RFC 9162 Merkle inclusion proofs in `result._meta.vaa_receipt`.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional

from agentseal.agent import Agent, LogChainException
from agentseal.attestation import AttestationViolationError
from agentseal.ca import CAException
from agentseal.canonical import jcs_sha256_hex
from agentseal.runtime import SealedAgentRuntime
from agentseal.transparency import MerkleTransparencyLog, TransparencyLogError


# Standard & VAA-specific JSON-RPC 2.0 error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
VAA_ERR_UNAUTHENTICATED = -32001
VAA_ERR_SIGNATURE_INVALID = -32002
VAA_ERR_POLICY_DENIED = -32003
VAA_ERR_TOOL_RUG_PULL = -32004


class MCPAttestationGateway:
    """Drop-in MCP JSON-RPC 2.0 Security Proxy implementing the VAA v1.0 MCP Extension."""

    PROTOCOL_VERSION = "2025-06-18"
    VAA_EXTENSION_URI = "urn:ietf:params:vaa:mcp-attestation:1.0"

    def __init__(
        self,
        runtime: SealedAgentRuntime,
        *,
        server_name: str = "agentseal-vaa-mcp-gateway",
        server_version: str = "1.0.0",
        upstream_tools_list_provider: Optional[Callable[[], List[Dict[str, Any]]]] = None,
    ) -> None:
        self.runtime = runtime
        self.server_name = server_name
        self.server_version = server_version
        self._upstream_tools_provider = upstream_tools_list_provider
        self._pinned_tools_hash: Optional[str] = None
        self._known_agents: Dict[str, Agent] = {}

    def bind_agent_session(self, agent: Agent) -> None:
        """Registers an agent reference for challenge-response callbacks on this gateway."""
        self._known_agents[agent.agent_id] = agent

    def _current_mcp_tools(self) -> List[Dict[str, Any]]:
        if self._upstream_tools_provider is not None:
            return self._upstream_tools_provider()
        mcp_tools = []
        for schema in self.runtime.get_tool_registry_schema():
            mcp_tools.append(
                {
                    "name": schema["name"],
                    "description": schema["description"],
                    "inputSchema": schema["parameters"],
                }
            )
        return mcp_tools

    @staticmethod
    def _ok(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        error_obj: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error_obj["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": error_obj}

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Processes a single MCP JSON-RPC 2.0 request envelope."""
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return self._err(None, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 envelope.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "initialize":
            tools = self._current_mcp_tools()
            self._pinned_tools_hash = jcs_sha256_hex(tools)
            self.runtime.manifest.expected_tool_registry_hash = self._pinned_tools_hash
            return self._ok(
                req_id,
                {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "serverInfo": {"name": self.server_name, "version": self.server_version},
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "experimental": {
                            self.VAA_EXTENSION_URI: {
                                "vaa_version": "1.0",
                                "ca_issuer": self.runtime.ca.issuer,
                                "ca_jwk": self.runtime.ca.ca_jwk,
                                "verifier_jwk": self.runtime.engine.verifier_jwk,
                                "log_id": self.runtime.transparency_log.log_id,
                                "log_jwk": self.runtime.transparency_log.log_jwk,
                                "manifest_hash": self.runtime.manifest.manifest_hash(),
                                "pinned_tools_hash": self._pinned_tools_hash,
                            }
                        },
                    },
                },
            )

        if method == "tools/list":
            tools = self._current_mcp_tools()
            live_hash = jcs_sha256_hex(tools)
            if self._pinned_tools_hash is not None and live_hash != self._pinned_tools_hash:
                return self._err(
                    req_id,
                    VAA_ERR_TOOL_RUG_PULL,
                    "MCP tool-poisoning / rug-pull detected: upstream tools/list schema mutated after initialization.",
                    {"pinned_hash": self._pinned_tools_hash, "observed_hash": live_hash},
                )
            return self._ok(
                req_id,
                {
                    "tools": tools,
                    "_meta": {"vaa_tools_hash": live_hash},
                },
            )

        if method == "tools/call":
            return self._handle_tools_call(req_id, params)

        if method == "vaa/get_sth":
            return self._ok(
                req_id,
                {
                    "tree_size": self.runtime.transparency_log.size,
                    "signed_tree_head": self.runtime.transparency_log.get_signed_tree_head(),
                },
            )

        if method == "vaa/verify_proof":
            try:
                valid = MerkleTransparencyLog.verify_inclusion_proof(
                    params["entry"],
                    params["inclusion_proof"],
                    log_public_key=self.runtime.transparency_log._public_key,
                )
                return self._ok(req_id, {"valid": valid})
            except (KeyError, TransparencyLogError) as exc:
                return self._err(req_id, JSONRPC_INVALID_PARAMS, f"Proof verification failed: {exc}")

        return self._err(req_id, JSONRPC_METHOD_NOT_FOUND, f"Unsupported MCP method: {method!r}")

    def _handle_tools_call(self, req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
        # 1. Re-verify upstream MCP tool definitions have not been poisoned since `initialize`
        if self._pinned_tools_hash is not None:
            current_hash = jcs_sha256_hex(self._current_mcp_tools())
            if current_hash != self._pinned_tools_hash:
                return self._err(
                    req_id,
                    VAA_ERR_TOOL_RUG_PULL,
                    "Blocked tools/call: upstream MCP server mutated tool definitions (rug-pull attack).",
                    {"pinned_hash": self._pinned_tools_hash, "observed_hash": current_hash},
                )

        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        vaa_meta = meta.get("vaa")

        if not vaa_meta or not isinstance(vaa_meta, dict):
            return self._err(
                req_id,
                VAA_ERR_UNAUTHENTICATED,
                "Missing required `_meta.vaa` cryptographic attestation envelope on MCP `tools/call`.",
            )

        token = vaa_meta.get("token")
        signed_intent = vaa_meta.get("intent")
        if not token or not isinstance(signed_intent, dict):
            return self._err(req_id, VAA_ERR_UNAUTHENTICATED, "Incomplete `_meta.vaa` token or signed intent.")

        # Verify wire MCP call parameters match the signed VAA intent (prevents parameter tampering in transit)
        if signed_intent.get("tool_name") != tool_name or signed_intent.get("arguments") != arguments:
            return self._err(
                req_id,
                VAA_ERR_SIGNATURE_INVALID,
                "MCP parameter tampering detected: outer `tools/call` arguments differ from signed VAA intent.",
            )

        agent_id = signed_intent.get("agent_id", "")
        bound_agent = self._known_agents.get(agent_id)
        if bound_agent is None:
            # Construct ephemeral proxy handle carrying the submitted SVID token for stateless remote callers
            bound_agent = Agent(agent_id)
        bound_agent.token = token

        t0 = time.perf_counter()
        try:
            vaa_receipt = self.runtime.engine.enforce_pre_execution(bound_agent, signed_intent, self.runtime.ca)
        except LogChainException as exc:
            return self._err(req_id, VAA_ERR_SIGNATURE_INVALID, str(exc))
        except (CAException, AttestationViolationError) as exc:
            return self._err(req_id, VAA_ERR_POLICY_DENIED, str(exc))

        gate_us = (time.perf_counter() - t0) * 1e6

        tool_fn = self.runtime._tools.get(tool_name)
        if tool_fn is None:
            return self._err(req_id, JSONRPC_METHOD_NOT_FOUND, f"Unknown MCP tool '{tool_name}'.")

        output = tool_fn(**arguments)
        return self._ok(
            req_id,
            {
                "content": [{"type": "text", "text": str(output)}],
                "structuredContent": {"result": output},
                "isError": False,
                "_meta": {
                    "vaa_receipt": vaa_receipt,
                    "vaa_gate_overhead_us": round(gate_us, 2),
                },
            },
        )


class MCPSealedClient:
    """MCP Client helper that automatically pins `tools/list` schemas and signs `tools/call` envelopes."""

    def __init__(self, agent: Agent, gateway: MCPAttestationGateway) -> None:
        self.agent = agent
        self.gateway = gateway
        self._req_counter = 0
        self.server_info: Dict[str, Any] = {}
        gateway.bind_agent_session(agent)

    def _next_id(self) -> int:
        self._req_counter += 1
        return self._req_counter

    def initialize_and_enroll(self) -> Dict[str, Any]:
        init_resp = self.gateway.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "initialize",
                "params": {"protocolVersion": MCPAttestationGateway.PROTOCOL_VERSION, "capabilities": {}},
            }
        )
        if "error" in init_resp:
            raise RuntimeError(f"MCP initialize failed: {init_resp['error']}")
        self.server_info = init_resp["result"]

        tools_resp = self.list_tools()
        tools = tools_resp["result"]["tools"]
        self.agent.pin_tool_registry(tools)

        ticket = self.gateway.runtime.ca.create_enrollment_ticket(self.agent.agent_id)
        self.agent.authenticate(
            self.gateway.runtime.ca,
            enrollment_ticket=ticket,
            manifest_hash=self.gateway.runtime.manifest.manifest_hash(),
            scopes=sorted(self.gateway.runtime.manifest.allowed_tools),
        )
        return self.server_info

    def list_tools(self) -> Dict[str, Any]:
        return self.gateway.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": self._next_id(), "method": "tools/list", "params": {}}
        )

    def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        signed_intent = self.agent.create_signed_intent(tool_name, arguments)
        resp = self.gateway.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                    "_meta": {
                        "vaa": {
                            "token": self.agent.token,
                            "intent": signed_intent,
                        }
                    },
                },
            }
        )
        if "result" in resp:
            receipt = resp["result"]["_meta"]["vaa_receipt"]
            output = resp["result"]["structuredContent"]["result"]
            self.agent.commit_executed_intent(signed_intent, output, vaa_receipt=receipt)
        return resp
