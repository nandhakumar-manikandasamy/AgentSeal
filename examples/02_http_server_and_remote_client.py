"""Example 02: Out-of-Process HTTP Attestation Server, Remote Client & OpenTelemetry Export.

Demonstrates VAA v1.0 across an OS/network trust boundary:
1. Spinning up `VAAHttpServer` on `127.0.0.1:0` in a daemon background thread so the agent
   worker never holds in-memory access to CA, Verifier, or Merkle signing keys.
2. Connecting `RemoteAttestationClient` and `RemoteSealedRuntime` over stdlib HTTP.
3. Remote Proof-of-Possession (`vaa-enroll-v1`) enrollment and `POST /v1/token/verify`.
4. Compliant remote pre-execution tool gating + blocked SQL injection attack (0 side effects).
5. Exporting OpenTelemetry `gen_ai.vaa.*` spans & OTLP JSON via `VAAOpenTelemetryExporter`.
6. Auditing `/v1/log/sth`, `/v1/log/verify-proof`, and `/v1/crl` before clean server shutdown.

Run directly:
    python examples/02_http_server_and_remote_client.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentseal import (
    Agent,
    BehavioralManifest,
    RemoteAttestationClient,
    RemoteCAError,
    RemoteSealedRuntime,
    RiskTier,
    ToolConstraint,
    VAAHttpError,
    VAAHttpServer,
    VAAOpenTelemetryExporter,
)


def _section(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    print("AgentSeal v1.0 -- Example 02: Out-of-Process VAAHttpServer & RemoteSealedRuntime")

    manifest = BehavioralManifest(
        allowed_tools={"fetch_order_summary", "export_invoice_pdf"},
        blocked_patterns=["DROP TABLE", "/etc/shadow"],
        tool_constraints={
            "fetch_order_summary": ToolConstraint(risk_tier=RiskTier.LOW, read_only_sql=True),
            "export_invoice_pdf": ToolConstraint(
                risk_tier=RiskTier.LOW,
                allowed_path_prefixes=["/workspace/invoices"],
            ),
        },
    )

    server = VAAHttpServer(
        host="127.0.0.1",
        port=0,
        manifest=manifest,
        require_enrollment_ticket=True,
    )
    base_url = server.start_background()

    try:
        _section("1. VAA HTTP Service Discovery (`GET /v1/health`)")
        client = RemoteAttestationClient(base_url)
        remote_runtime = RemoteSealedRuntime(client)
        health = client.get_health()

        assert health["status"] == "ok"
        assert health["vaa_version"] == "1.0"
        assert health["ca_kid"] != health["verifier_kid"] != health["log_kid"]
        print(f"Listening URL   : {base_url}")
        print(f"Trust Domain    : {health['trust_domain']}")
        print(f"Separated Keys  : ca_kid={health['ca_kid'][:12]}..., verifier_kid={health['verifier_kid'][:12]}..., log_kid={health['log_kid'][:12]}...")

        local_side_effects: list[str] = []

        @remote_runtime.seal_tool()
        def fetch_order_summary(sql: str) -> dict[str, Any]:
            """Queries read-only customer order totals."""
            local_side_effects.append(f"SQL:{sql}")
            return {"orders_matched": 4, "gross_usd": 2940.00}

        @remote_runtime.seal_tool()
        def export_invoice_pdf(file_path: str) -> str:
            """Writes a customer invoice PDF inside /workspace/invoices."""
            local_side_effects.append(f"EXPORT:{file_path}")
            return f"rendered:{file_path}"

        otel_exporter = VAAOpenTelemetryExporter(
            service_name="billing-worker-service",
            trust_domain=health["trust_domain"],
        )

        _section("2. Remote PoP Enrollment (`/v1/tickets` -> `/v1/enroll` -> `/v1/token/verify`)")
        worker = Agent("remote-billing-worker-01", system_prompt="Process paid customer invoices.")
        svid = remote_runtime.enroll_agent(worker, pin_registry=True)
        verify_resp = client.verify_token(svid)
        assert verify_resp["valid"] is True
        print(f"Worker SPIFFE ID: {verify_resp['claims']['spiffe_id']}")
        print(f"Token Verified  : {verify_resp['valid']} (jti={verify_resp['claims']['jti']})")

        _section("3. Compliant HTTP Pre-Execution Calls & Blocked SQLi Attack")
        res1 = fetch_order_summary(
            agent=worker,
            sql="SELECT order_id, total_usd FROM orders WHERE status = 'PAID'",
        )
        otel_exporter.record_execution(res1, agent=worker)

        res2 = export_invoice_pdf(
            agent=worker,
            file_path="/workspace/invoices/inv_2026_1101.pdf",
        )
        otel_exporter.record_execution(res2, agent=worker)
        assert len(local_side_effects) == 2
        print(f"[HTTP 200 ALLOW] fetch_order_summary -> {res1.output} (overhead={res1.enforcement_overhead_us:.1f} us)")
        print(f"[HTTP 200 ALLOW] export_invoice_pdf  -> {res2.output} (overhead={res2.enforcement_overhead_us:.1f} us)")

        # Destructive SQLi attempt over HTTP: blocked on server BEFORE local function executes!
        side_effects_before = len(local_side_effects)
        caught_http_denial: VAAHttpError | None = None
        try:
            fetch_order_summary(
                agent=worker,
                sql="SELECT * FROM orders; DROP TABLE orders; --",
            )
        except RemoteCAError as err:
            caught_http_denial = err
            otel_exporter.record_span(
                err.vaa_receipt,
                agent_id=worker.agent_id,
                token=worker.token,
                tool_name="fetch_order_summary",
                gate_overhead_us=float(err.payload.get("gate_overhead_us", 0.0)),
                decision=err.decision,
                error=str(err),
            )
            print(
                f"[HTTP {err.status_code} {err.decision}] Blocked pre-execution: "
                f"revoked={err.revoked}, leaf={err.vaa_receipt['log_leaf_index'] if err.vaa_receipt else 'n/a'}"
            )

        assert caught_http_denial is not None
        assert caught_http_denial.status_code == 403
        assert caught_http_denial.decision == "DENY_AND_REVOKE"
        assert caught_http_denial.revoked is True
        assert len(local_side_effects) == side_effects_before
        print(f"Local tool side effects from blocked HTTP call: {len(local_side_effects) - side_effects_before} (expected 0)")

        _section("4. OpenTelemetry `gen_ai.vaa.*` Spans & OTLP Payload Export")
        assert len(otel_exporter.spans) == 3
        allow_attrs = otel_exporter.spans[0]["attributes"]
        deny_attrs = otel_exporter.spans[2]["attributes"]
        required_otel_keys = {
            "gen_ai.vaa.agent_id",
            "gen_ai.vaa.spiffe_id",
            "gen_ai.vaa.decision",
            "gen_ai.vaa.risk_score",
            "gen_ai.vaa.merkle_leaf_index",
            "gen_ai.vaa.merkle_root",
            "gen_ai.vaa.gate_overhead_us",
        }
        assert required_otel_keys.issubset(allow_attrs.keys())
        assert allow_attrs["gen_ai.vaa.decision"] == "ALLOW"
        assert deny_attrs["gen_ai.vaa.decision"] == "DENY_AND_REVOKE"

        otlp_payload = otel_exporter.export_otlp_payload()
        otlp_span_count = len(otlp_payload["resourceSpans"][0]["scopeSpans"][0]["spans"])
        assert otlp_span_count == 3
        print(f"Exported OTLP spans: {otlp_span_count}")
        print(
            f"Span[0] ALLOW -> spiffe={allow_attrs['gen_ai.vaa.spiffe_id']}, "
            f"leaf={allow_attrs['gen_ai.vaa.merkle_leaf_index']}, risk={allow_attrs['gen_ai.vaa.risk_score']}"
        )
        print(
            f"Span[2] DENY  -> decision={deny_attrs['gen_ai.vaa.decision']}, "
            f"leaf={deny_attrs['gen_ai.vaa.merkle_leaf_index']}, risk={deny_attrs['gen_ai.vaa.risk_score']}"
        )

        _section("5. Remote Signed Tree Head (`/v1/log/sth`), Proof Check & Signed CRL (`/v1/crl`)")
        sth_resp = client.get_signed_tree_head()
        proof_ok = client.verify_inclusion_proof(
            res1.vaa_receipt,
            res1.vaa_receipt["inclusion_proof"],
        )
        crl_resp = client.get_signed_crl()

        expected_spiffe = client.normalize_spiffe_id(worker.agent_id)
        assert sth_resp["tree_size"] == 3
        assert proof_ok is True
        assert worker.agent_id in crl_resp["revoked_agents"]
        assert expected_spiffe in crl_resp["revoked_agents"]

        print(f"Verified `/v1/log/sth`  : tree_size={sth_resp['tree_size']}, root={sth_resp['root_hash'][:36]}...")
        print(f"Verified `/v1/log/verify-proof` (local + remote): {proof_ok}")
        print(f"Verified `/v1/crl`      : revoked_agents={crl_resp['revoked_agents']}")
    finally:
        server.shutdown()
        print("\n[OK] VAAHttpServer shut down cleanly. Example 02 completed successfully.")


if __name__ == "__main__":
    main()
