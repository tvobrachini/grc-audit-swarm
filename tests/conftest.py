"""Shared test configuration."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture(autouse=True)
def _isolated_evidence_vault(tmp_path, monkeypatch):
    """Keep every test's evidence vault in a temp dir, never the repo's.

    DEMO_MODE registers its synthetic evidence in the vault, so API and demo
    tests would otherwise write into evidence_vault/ at the repo root. Tests
    that need a specific path still override this with their own setenv.
    """
    monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path / "evidence_vault"))


@pytest.fixture(autouse=True)
def _isolated_sessions_file(tmp_path, monkeypatch):
    """API startup reads and may update the sessions file: never the repo's."""
    from swarm import session_manager

    # Unset, the anchors file is next to the sessions file.
    monkeypatch.delenv("TRAIL_ANCHORS_PATH", raising=False)
    monkeypatch.setattr(
        session_manager, "SESSIONS_PATH", str(tmp_path / "sessions.json")
    )


@pytest.fixture(autouse=True)
def _no_named_provider(monkeypatch):
    """A test names the drafting provider itself, whatever the shell has set."""
    monkeypatch.delenv("LLM_PROVIDER", raising=False)


@pytest.fixture(autouse=True)
def _prompts_hold_no_evidence(monkeypatch):
    """Tests that call a crew or the gateway directly send made-up text. Without
    this declaration both refuse. ``AuditFlow`` declares its own source."""
    from swarm.client_evidence import EvidenceSource, prompts_hold

    monkeypatch.delenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with prompts_hold(EvidenceSource.NONE):
        yield


@pytest.fixture(autouse=True)
def _reviewer_tokens_off(monkeypatch):
    """Per-reviewer tokens (ADR-012) are off unless a test turns them on, and
    no test inherits another's failed-attempt count or cached tokens file."""
    monkeypatch.delenv("REVIEWER_TOKENS_FILE", raising=False)
    from api import reviewer_tokens

    reviewer_tokens.limiter.reset()
    reviewer_tokens.clear_cache()
    yield
    reviewer_tokens.limiter.reset()
    reviewer_tokens.clear_cache()
