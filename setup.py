"""Compatibility build shim for setuptools < 61 alongside PEP 621 `pyproject.toml`.

When `setuptools >= 61.0` is active (e.g., modern pip/build environments and Docker),
`setuptools.setup()` delegates 100% of project metadata to `pyproject.toml` (`[project]`).
When offline builds run under older system `setuptools < 61.0` (prior to PEP 621 support),
this shim supplies the identical AgentSeal v1.0 metadata so `sdist` and `bdist_wheel`
produce complete, standards-compliant distributions without network downloads.
"""

from __future__ import annotations

from pathlib import Path

import setuptools


def _setuptools_major() -> int:
    raw = getattr(setuptools, "__version__", "0").split(".", 1)[0]
    digits = "".join(ch for ch in raw if ch.isdigit())
    return int(digits) if digits else 0


if _setuptools_major() >= 61:
    setuptools.setup()
else:
    _ROOT = Path(__file__).resolve().parent
    setuptools.setup(
        name="agentseal-vaa",
        version="1.1.1",
        description=(
            "Verifiable security for AI agents: cryptographic identity, pre-execution tool "
            "and MCP enforcement, secure multi-agent delegation, and tamper-evident Merkle audit trails."
        ),
        long_description=(_ROOT / "README.md").read_text(encoding="utf-8"),
        long_description_content_type="text/markdown",
        license="Apache-2.0",
        author="Nandhakumar M",
        url="https://github.com/nandhakumar-manikandasamy/AgentSeal",
        project_urls={
            "Homepage": "https://github.com/nandhakumar-manikandasamy/AgentSeal",
            "Repository": "https://github.com/nandhakumar-manikandasamy/AgentSeal",
            "Specification": "https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/VAA-SPEC-v1.0.md",
            "IETF-Draft": "https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/draft-nandhakumar-wimse-vaa-00.md",
            "MCP-SEP": "https://github.com/nandhakumar-manikandasamy/AgentSeal/blob/main/spec/MCP-SEP-vaa-attestation.md",
        },
        python_requires=">=3.10",
        packages=setuptools.find_packages(include=["agentseal*"]),
        install_requires=[
            "cryptography>=41.0.0",
        ],
        extras_require={
            "dev": [
                "pytest>=7.4.0",
                "numpy>=1.24.0",
                "setuptools>=68.0.0",
                "wheel>=0.40.0",
            ],
        },
        entry_points={
            "console_scripts": [
                "agentseal = agentseal.cli:main",
            ],
        },
        keywords=[
            "ai-security",
            "agent-identity",
            "non-human-identity",
            "attestation",
            "mcp",
            "model-context-protocol",
            "ed25519",
            "merkle-tree",
            "prompt-injection",
            "rfc8785",
            "rfc9162",
        ],
        classifiers=[
            "Development Status :: 4 - Beta",
            "Intended Audience :: Developers",
            "Intended Audience :: Science/Research",
            "License :: OSI Approved :: Apache Software License",
            "Programming Language :: Python :: 3",
            "Programming Language :: Python :: 3.10",
            "Programming Language :: Python :: 3.11",
            "Programming Language :: Python :: 3.12",
            "Programming Language :: Python :: 3.13",
            "Topic :: Security :: Cryptography",
            "Topic :: Scientific/Engineering :: Artificial Intelligence",
        ],
    )
