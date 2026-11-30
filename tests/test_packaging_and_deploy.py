"""Tests for AgentSeal v1.0 PyPI packaging, CLI `serve` command, and Docker deployment configuration.

Validates:
1. Offline `sdist` (`.tar.gz`) and `bdist_wheel` (`.whl`) builds via `setuptools.build_meta` with zero network access.
2. Archive inspection (`zipfile` & `tarfile`) confirming all 13 `agentseal/*.py` modules and `console_scripts`
   (`agentseal = agentseal.cli:main`) metadata are present, and ZERO `.env`, `*.docx`, private keys, or
   unapproved legacy directories/files leak into distribution artifacts.
3. `agentseal serve` CLI parser, short-lived `VAAHttpServer` startup, `/v1/health` probe, remote PoP enrollment,
   persistent RFC 9162 `.vaa_log.jsonl` auditing, and graceful `SIGTERM` / subprocess shutdown.
4. Production-hardened `Dockerfile`, `.dockerignore`, and `docker-compose.yml` security directives.
"""

from __future__ import annotations

import configparser
import json
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Set

import pytest

from agentseal import (
    Agent,
    BehavioralManifest,
    RemoteAttestationClient,
    RemoteSealedRuntime,
    RiskTier,
    ToolConstraint,
    __version__,
)
from agentseal.cli import build_parser, create_server_from_args, main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_AGENTSEAL_MODULES: Set[str] = {
    "__init__.py",
    "__main__.py",
    "agent.py",
    "attestation.py",
    "ca.py",
    "canonical.py",
    "cli.py",
    "delegation.py",
    "integrations.py",
    "mcp_gateway.py",
    "runtime.py",
    "server.py",
    "transparency.py",
}

FORBIDDEN_SUFFIXES = (
    ".env",
    ".docx",
    ".pdf",
    ".pem",
    ".key",
    ".p12",
    ".vaa_log.jsonl",
    ".sqlite3",
)

ALLOWED_SDIST_TOP_ENTRIES: Set[str] = {
    ".dockerignore",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "Dockerfile",
    "LICENSE",
    "MANIFEST.in",
    "PKG-INFO",
    "README.md",
    "SECURITY.md",
    "agentseal",
    "agentseal.egg-info",
    "agentseal_vaa.egg-info",
    "benchmarks",
    "demo.py",
    "docker-compose.yml",
    "examples",
    "experiment_llm.py",
    "pyproject.toml",
    "run_experiments.py",
    "setup.cfg",
    "setup.py",
    "spec",
    "testbed",
    "tests",
}

PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{32,}-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def _assert_clean_archive_member_names(member_names: list[str], archive_label: str) -> None:
    """Asserts that no secrets, manuscripts, private key files, or unapproved directories appear in an archive."""
    for raw_name in member_names:
        norm = raw_name.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        lower_norm = norm.lower()
        lower_base = base.lower()

        assert base != ".env" and not base.startswith(".env."), (
            f"Forbidden env file packaged in {archive_label}: {norm}"
        )
        for suffix in FORBIDDEN_SUFFIXES:
            assert not lower_base.endswith(suffix), (
                f"Forbidden artifact ({suffix}) packaged in {archive_label}: {norm}"
            )
        for banned_dir in ("studies/", "proofs/", "baselines_v2/", "attacks_v2/", "gemini.md"):
            assert banned_dir not in lower_norm, (
                f"Forbidden directory/file ({banned_dir}) leaked into {archive_label}: {norm}"
            )


# ---------------------------------------------------------------------------
# 1. Offline PyPI Wheel & Sdist Build + Content/Hygiene Inspection
# ---------------------------------------------------------------------------


def test_offline_wheel_and_sdist_build_and_hygiene(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build_meta = pytest.importorskip("setuptools.build_meta")
    transient_dirs = [
        REPO_ROOT / "build",
        REPO_ROOT / "agentseal.egg-info",
        REPO_ROOT / "agentseal_vaa.egg-info",
        REPO_ROOT / "UNKNOWN.egg-info",
    ]
    preexisting = {d: d.exists() for d in transient_dirs}

    monkeypatch.chdir(REPO_ROOT)
    try:
        sdist_filename = build_meta.build_sdist(str(tmp_path))
        wheel_filename = build_meta.build_wheel(str(tmp_path))
    finally:
        for d, existed in preexisting.items():
            if not existed and d.exists():
                shutil.rmtree(d, ignore_errors=True)

    sdist_path = tmp_path / sdist_filename
    wheel_path = tmp_path / wheel_filename
    assert sdist_path.is_file() and sdist_filename.endswith(".tar.gz")
    assert wheel_path.is_file() and wheel_filename.endswith(".whl")
    valid_dist_prefixes = (f"agentseal_vaa-{__version__}", f"agentseal-vaa-{__version__}")
    assert any(p in sdist_filename for p in valid_dist_prefixes), f"Unexpected sdist name: {sdist_filename}"
    assert f"agentseal_vaa-{__version__}" in wheel_filename, f"Unexpected wheel name: {wheel_filename}"

    # --- Inspect built Wheel (.whl) ---
    dist_info_prefix = f"agentseal_vaa-{__version__}.dist-info/"
    with zipfile.ZipFile(wheel_path, "r") as zf:
        whl_names = zf.namelist()
        _assert_clean_archive_member_names(whl_names, "wheel")

        for name in whl_names:
            assert name.startswith("agentseal/") or name.startswith(dist_info_prefix), (
                f"Unexpected top-level entry in wheel: {name}"
            )

        whl_modules = {
            name.split("/", 1)[1]
            for name in whl_names
            if name.startswith("agentseal/") and name.endswith(".py") and name.count("/") == 1
        }
        assert whl_modules == EXPECTED_AGENTSEAL_MODULES

        entry_points_files = [n for n in whl_names if n.endswith(".dist-info/entry_points.txt")]
        assert len(entry_points_files) == 1
        cp = configparser.ConfigParser()
        cp.read_string(zf.read(entry_points_files[0]).decode("utf-8"))
        assert "console_scripts" in cp
        assert cp["console_scripts"].get("agentseal") == "agentseal.cli:main"

        metadata_files = [n for n in whl_names if n.endswith(".dist-info/METADATA")]
        assert len(metadata_files) == 1
        metadata_text = zf.read(metadata_files[0]).decode("utf-8")
        assert "Name: agentseal-vaa" in metadata_text
        assert f"Version: {__version__}" in metadata_text
        assert re.search(
            r"^Requires-Dist:\s*cryptography\s*\(?>=41\.0\.0\)?",
            metadata_text,
            re.MULTILINE,
        ), f"Missing cryptography Requires-Dist in METADATA:\n{metadata_text}"

        for name in whl_names:
            text = zf.read(name).decode("utf-8", errors="ignore")
            assert not PEM_PRIVATE_KEY_BLOCK_RE.search(text), (
                f"Private key PEM block found in wheel member {name}"
            )

    # --- Inspect built Source Distribution (.tar.gz) ---
    with tarfile.open(sdist_path, "r:gz") as tf:
        sdist_members = [m for m in tf.getmembers() if m.isfile()]
        sdist_names = [m.name.replace("\\", "/") for m in sdist_members]
        _assert_clean_archive_member_names(sdist_names, "sdist")

        prefix = f"agentseal_vaa-{__version__}/"
        if sdist_names and sdist_names[0].startswith(f"agentseal-vaa-{__version__}/"):
            prefix = f"agentseal-vaa-{__version__}/"
        for name in sdist_names:
            assert name.startswith(prefix), f"Unexpected sdist root prefix: {name}"
            rel_top = name[len(prefix) :].split("/", 1)[0]
            assert rel_top in ALLOWED_SDIST_TOP_ENTRIES, (
                f"Unapproved top-level entry packaged in sdist: {rel_top} ({name})"
            )

        sdist_modules = {
            name[len(prefix) + len("agentseal/") :]
            for name in sdist_names
            if name.startswith(f"{prefix}agentseal/")
            and name.endswith(".py")
            and name[len(prefix) :].count("/") == 1
        }
        assert sdist_modules == EXPECTED_AGENTSEAL_MODULES
        assert f"{prefix}pyproject.toml" in sdist_names
        assert f"{prefix}PKG-INFO" in sdist_names

        ep_candidates = [n for n in sdist_names if n.endswith("entry_points.txt")]
        assert ep_candidates, "Expected entry_points.txt inside sdist egg-info metadata"
        ep_raw = tf.extractfile(ep_candidates[0])
        assert ep_raw is not None
        cp_sdist = configparser.ConfigParser()
        cp_sdist.read_string(ep_raw.read().decode("utf-8"))
        assert cp_sdist["console_scripts"].get("agentseal") == "agentseal.cli:main"

        for member in sdist_members:
            extracted = tf.extractfile(member)
            assert extracted is not None
            text = extracted.read().decode("utf-8", errors="ignore")
            assert not PEM_PRIVATE_KEY_BLOCK_RE.search(text), (
                f"Private key PEM block found in sdist member {member.name}"
            )


# ---------------------------------------------------------------------------
# 2. `agentseal serve` CLI Parser, Live HTTP Healthcheck, & Graceful Shutdown
# ---------------------------------------------------------------------------


def test_cli_serve_parser_defaults_and_custom_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()

    # Default arguments
    default_args = parser.parse_args(["serve"])
    assert default_args.command == "serve"
    assert default_args.host == "127.0.0.1"
    assert default_args.port == 8440
    assert default_args.trust_domain == "agentseal.local"
    assert default_args.log_path is None
    assert default_args.allowed_tools is None

    # Full container / operator flag set
    args = parser.parse_args(
        [
            "serve",
            "--host",
            "0.0.0.0",
            "--port",
            "8440",
            "--trust-domain",
            "prod.agentseal.local",
            "--log-path",
            "/var/lib/agentseal/audit.vaa_log.jsonl",
            "--allowed-tools",
            "query_db",
            "read_report,send_alert",
            "--blocked-patterns",
            "DROP TABLE",
            "--require-ticket",
            "--json",
        ]
    )
    assert args.host == "0.0.0.0"
    assert args.port == 8440
    assert args.trust_domain == "prod.agentseal.local"
    assert args.log_path == "/var/lib/agentseal/audit.vaa_log.jsonl"
    assert args.require_ticket is True
    assert args.json is True

    # Invalid port and missing manifest file return exit code 1 cleanly
    assert cli_main(["serve", "--port", "70000"]) == 1
    assert "65535" in capsys.readouterr().err

    assert cli_main(["serve", "--manifest", str(tmp_path / "nonexistent_manifest.json")]) == 1
    assert "Manifest file not found" in capsys.readouterr().err


def test_cli_serve_manifest_loading_healthcheck_and_merkle_persistence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_file = tmp_path / "policy.json"
    manifest_obj = BehavioralManifest(
        allowed_tools={"read_invoice"},
        blocked_patterns=["DROP TABLE"],
        tool_constraints={
            "read_invoice": ToolConstraint(risk_tier=RiskTier.LOW, read_only_sql=True),
        },
    )
    manifest_file.write_text(
        json.dumps(
            {
                "allowed_tools": ["read_invoice"],
                "blocked_patterns": ["DROP TABLE"],
                "tool_constraints": {
                    "read_invoice": {"risk_tier": "LOW", "read_only_sql": True},
                },
            }
        ),
        encoding="utf-8",
    )
    log_path = tmp_path / "audit.vaa_log.jsonl"

    parser = build_parser()
    args = parser.parse_args(
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--trust-domain",
            "mesh.agentseal.local",
            "--log-path",
            str(log_path),
            "--manifest",
            str(manifest_file),
            "--allowed-tools",
            "ping_status",
        ]
    )

    server = create_server_from_args(args)
    base_url = server.start_background()
    try:
        # Probe /v1/health with stdlib urllib.request (mirroring Dockerfile HEALTHCHECK)
        with urllib.request.urlopen(f"{base_url}/v1/health", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))

        assert health["status"] == "ok"
        assert health["vaa_version"] == "1.0"
        assert health["trust_domain"] == "mesh.agentseal.local"
        assert health["allowed_tools"] == ["ping_status", "read_invoice"]
        assert health["tree_size"] == 0
        assert manifest_obj.manifest_hash() != health["manifest_hash"]  # merged with ping_status

        # Remote PoP enrollment + pre-execution attestation over HTTP
        remote_rt = RemoteSealedRuntime(base_url)

        @remote_rt.seal_tool()
        def read_invoice(query: str) -> str:
            return f"rows:{query}"

        agent = Agent("deploy-worker-1")
        remote_rt.enroll_agent(agent)
        res = read_invoice(agent=agent, query="SELECT id FROM invoices WHERE id = 42")
        assert res.output == "rows:SELECT id FROM invoices WHERE id = 42"

        client = RemoteAttestationClient(base_url)
        sth = client.get_signed_tree_head()
        assert sth["tree_size"] == 1
    finally:
        server.shutdown()

    # Persisted RFC 9162 Merkle JSONL log passes `agentseal inspect-log`
    assert log_path.is_file()
    rc = cli_main(
        [
            "inspect-log",
            str(log_path),
            "--verifier-jwk",
            json.dumps(server.engine.verifier_jwk),
            "--json",
        ]
    )
    assert rc == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["tree_size"] == 1
    assert inspected["decisions"] == {"ALLOW": 1}


def test_cli_serve_graceful_sigterm_and_subprocess_startup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. In-process graceful SIGTERM shutdown test on main thread
    log_file = tmp_path / "sigterm.vaa_log.jsonl"
    orig_sigterm = signal.getsignal(signal.SIGTERM)

    def _trigger_sigterm_after_ready() -> None:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if signal.getsignal(signal.SIGTERM) != orig_sigterm:
                time.sleep(0.1)
                signal.raise_signal(signal.SIGTERM)
                return
            time.sleep(0.02)

    killer = threading.Thread(target=_trigger_sigterm_after_ready, daemon=True)
    killer.start()
    rc = cli_main(
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--trust-domain",
            "sigterm.agentseal.local",
            "--log-path",
            str(log_file),
            "--allowed-tools",
            "health_ping",
            "--json",
        ]
    )
    killer.join(timeout=2.0)
    assert rc == 0

    lines = [ln for ln in capsys.readouterr().out.strip().splitlines() if ln.strip()]
    assert len(lines) == 2
    started_evt = json.loads(lines[0])
    stopped_evt = json.loads(lines[1])
    assert started_evt["event"] == "vaa_server_started"
    assert started_evt["status"] == "listening"
    assert started_evt["trust_domain"] == "sigterm.agentseal.local"
    assert started_evt["allowed_tools"] == ["health_ping"]
    assert stopped_evt["event"] == "vaa_server_stopped"
    assert stopped_evt["status"] == "stopped"

    # 2. Out-of-process `python -m agentseal serve` startup + live /v1/health check
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agentseal",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--trust-domain",
            "subproc.agentseal.local",
            "--allowed-tools",
            "fetch_item",
            "--json",
        ],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        banner_line = proc.stdout.readline().strip()
        assert banner_line, f"Server subprocess failed to emit JSON banner: {proc.stderr.read() if proc.stderr else ''}"
        banner = json.loads(banner_line)
        assert banner["status"] == "listening"
        assert banner["port"] > 0

        with urllib.request.urlopen(f"{banner['base_url']}/v1/health", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["trust_domain"] == "subproc.agentseal.local"
        assert health["allowed_tools"] == ["fetch_item"]
    finally:
        proc.terminate()
        proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# 3. Hardened `Dockerfile`, `.dockerignore`, and `docker-compose.yml` Validation
# ---------------------------------------------------------------------------


def test_dockerfile_multistage_hardening_directives() -> None:
    dockerfile_path = REPO_ROOT / "Dockerfile"
    assert dockerfile_path.is_file()
    content = dockerfile_path.read_text(encoding="utf-8")

    # Stage 1 (builder) & Stage 2 (runtime) using python:3.12-slim
    assert "FROM python:3.12-slim AS builder" in content
    assert "FROM python:3.12-slim AS runtime" in content
    assert "pip wheel --no-deps --wheel-dir /wheels ." in content
    assert "COPY --from=builder /wheels /wheels" in content

    # Non-root user/group `agentseal` UID/GID 10001 and persistent Merkle directory
    assert "agentseal" in content
    assert "10001" in content
    assert "/var/lib/agentseal" in content
    assert "USER 10001:10001" in content or "USER agentseal" in content

    # Runtime settings, port, stdlib Python healthcheck, and entrypoint
    assert "PYTHONUNBUFFERED=1" in content
    assert "EXPOSE 8440" in content
    assert "HEALTHCHECK" in content
    assert "urllib.request" in content
    assert "http://127.0.0.1:8440/v1/health" in content
    assert (
        'ENTRYPOINT ["agentseal", "serve", "--host", "0.0.0.0", "--port", "8440", '
        '"--log-path", "/var/lib/agentseal/audit.vaa_log.jsonl"]'
    ) in content


def test_dockerignore_strict_secret_and_artifact_exclusions() -> None:
    dockerignore_path = REPO_ROOT / ".dockerignore"
    assert dockerignore_path.is_file()
    active_patterns = {
        line.strip()
        for line in dockerignore_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

    required_patterns = {
        ".git",
        ".github",
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.p12",
        "*.docx",
        "*.pdf",
        "__pycache__",
        "*.py[cod]",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "*.egg-info",
        ".venv",
        "venv",
        "*.vaa_log.jsonl",
        "implementation_plan.md",
        "research_roadmap.md",
        "journal_proposal.md",
        "generate_paper.py",
    }
    missing = required_patterns - active_patterns
    assert not missing, f"Missing required .dockerignore exclusions: {sorted(missing)}"


def test_docker_compose_hardened_deployment_directives() -> None:
    compose_path = REPO_ROOT / "docker-compose.yml"
    assert compose_path.is_file()
    content = compose_path.read_text(encoding="utf-8")

    assert "vaa-server:" in content
    assert '"8440:8440"' in content or "8440:8440" in content
    assert "agentseal_merkle_data:/var/lib/agentseal" in content
    assert "read_only: true" in content
    assert 'tmpfs: ["/tmp"]' in content
    assert 'cap_drop: ["ALL"]' in content
    assert 'security_opt: ["no-new-privileges:true"]' in content
    assert "\nvolumes:\n  agentseal_merkle_data:" in content
