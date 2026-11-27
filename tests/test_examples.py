"""Pytest suite verifying all runnable AgentSeal v1.0 example scripts (`examples/`).

Ensures:
1. `examples/README.md` exists and documents how to run every example script cleanly.
2. Every example module (`01`..`04`) imports cleanly, exposes `main() -> None`, and
   completes all cryptographic/security assertions in-process.
3. Every example script executes cleanly as a standalone CLI subprocess (`python examples/0X_...py`)
   from the repository root with exit code `0` and zero stderr errors.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples"

EXAMPLE_SPECS = [
    (
        "01_sdk_pre_execution_guard.py",
        [
            "RFC 7800 Proof-of-Possession Workload Enrollment",
            "Inclusion proof verified",
            "VAAPrivacyAuditor report",
            "[OK] Example 01 completed successfully.",
        ],
    ),
    (
        "02_http_server_and_remote_client.py",
        [
            "VAA HTTP Service Discovery",
            "OpenTelemetry `gen_ai.vaa.*` Spans",
            "Verified `/v1/log/sth`",
            "Verified `/v1/crl`",
            "[OK] VAAHttpServer shut down cleanly. Example 02 completed successfully.",
        ],
    ),
    (
        "03_multi_agent_delegation_a2a.py",
        [
            "Verified AgentCard `planner`",
            "RFC 8693 nested `act` claim",
            "[BLOCKED Out-of-Scope Tool]",
            "[BLOCKED Cascading Revoke ]",
            "[OK] Example 03 completed successfully.",
        ],
    ),
    (
        "04_mcp_security_gateway.py",
        [
            "urn:ietf:params:vaa:mcp-attestation:1.0",
            "[BLOCKED -32001]",
            "[BLOCKED -32002]",
            "[BLOCKED -32003]",
            "[BLOCKED tools/call -32004]",
            "[OK] Example 04 completed successfully.",
        ],
    ),
]


def _load_example_module(script_name: str) -> ModuleType:
    script_path = EXAMPLES_DIR / script_name
    assert script_path.is_file(), f"Missing example script: {script_path}"
    module_name = f"_agentseal_example_{script_path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_examples_readme_documents_all_scripts() -> None:
    readme_path = EXAMPLES_DIR / "README.md"
    assert readme_path.is_file(), "examples/README.md must exist."
    content = readme_path.read_text(encoding="utf-8")

    for script_name, _ in EXAMPLE_SPECS:
        assert f"python examples/{script_name}" in content
    assert "AgentSeal" in content and "VAA v1.0" in content


@pytest.mark.parametrize(("script_name", "expected_markers"), EXAMPLE_SPECS)
def test_example_main_executes_in_process(
    script_name: str,
    expected_markers: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _load_example_module(script_name)
    assert hasattr(module, "main") and callable(module.main)

    ret = module.main()
    assert ret is None

    captured = capsys.readouterr()
    assert captured.err == ""
    for marker in expected_markers:
        assert marker in captured.out, f"Missing expected marker {marker!r} in {script_name} output."


@pytest.mark.parametrize(("script_name", "expected_markers"), EXAMPLE_SPECS)
def test_example_runs_as_cli_subprocess(
    script_name: str,
    expected_markers: list[str],
) -> None:
    rel_script = f"examples/{script_name}"
    proc = subprocess.run(
        [sys.executable, rel_script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, (
        f"{rel_script} exited with {proc.returncode}.\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    assert proc.stderr == ""
    for marker in expected_markers:
        assert marker in proc.stdout, f"Missing expected marker {marker!r} in {rel_script} CLI stdout."
