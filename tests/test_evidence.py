"""
Tests for EvidenceAssuranceProtocol and supporting utilities.
Covers: account ID redaction, configurable vault path, SHA-256 hashing,
        path-traversal protection, and verify_exact_quote.
"""

import hashlib
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from swarm.evidence import (
    EvidenceAssuranceProtocol,
    _redact_account_ids,
    unverified_findings,
)

# ─── Account ID Redaction ─────────────────────────────────────────────────────


class TestAccountIdRedaction:
    def test_standalone_account_id_is_redacted(self):
        text = '{"Account": "123456789012"}'
        assert "123456789012" not in _redact_account_ids(text)
        assert "[REDACTED]" in _redact_account_ids(text)

    def test_multiple_account_ids_all_redacted(self):
        text = "owner: 123456789012 delegated: 987654321098"
        result = _redact_account_ids(text)
        assert "123456789012" not in result
        assert "987654321098" not in result
        assert result.count("[REDACTED]") == 2

    def test_non_twelve_digit_numbers_not_redacted(self):
        text = "port 8080 or id 1234567890123"  # 13-digit — too long
        result = _redact_account_ids(text)
        assert "8080" in result
        assert "1234567890123" in result

    def test_eleven_digit_number_not_redacted(self):
        result = _redact_account_ids("ref 12345678901")
        assert "12345678901" in result

    def test_account_id_embedded_in_arn_is_redacted(self):
        arn = "arn:aws:iam::123456789012:user/alice"
        result = _redact_account_ids(arn)
        assert "123456789012" not in result
        assert "[REDACTED]" in result

    def test_text_without_account_ids_unchanged(self):
        text = '{"PasswordPolicy": {"MinimumPasswordLength": 14}}'
        assert _redact_account_ids(text) == text


# ─── EvidenceAssuranceProtocol ───────────────────────────────────────────────


class TestEvidenceRegistration:
    def test_register_returns_vault_id_and_sha256(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            '{"key": "value"}', "test.operation"
        )
        assert "vault_id" in result
        assert len(result["sha256"]) == 64

    def test_vault_file_written_to_custom_path(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence("payload", "op")
        expected = tmp_path / f"{result['vault_id']}.json"
        assert expected.exists()

    def test_vault_file_contains_correct_fields(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence("hello", "src.op")
        with open(tmp_path / f"{result['vault_id']}.json") as f:
            record = json.load(f)
        assert record["mcp_source"] == "src.op"
        assert record["raw_payload"] == "hello"
        assert record["sha256"] == result["sha256"]

    def test_account_ids_stripped_from_stored_payload(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        raw = '{"Account": "123456789012", "Region": "us-east-1"}'
        result = EvidenceAssuranceProtocol.register_evidence(raw, "op")
        with open(tmp_path / f"{result['vault_id']}.json") as f:
            record = json.load(f)
        assert "123456789012" not in record["raw_payload"]
        assert "[REDACTED]" in record["raw_payload"]

    def test_sha256_matches_sanitized_payload(self, tmp_path, monkeypatch):
        import hashlib

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        raw = "Account: 123456789012 data here"
        result = EvidenceAssuranceProtocol.register_evidence(raw, "op")
        sanitized = raw.replace("123456789012", "[REDACTED]")
        expected_hash = hashlib.sha256(sanitized.encode()).hexdigest()
        assert result["sha256"] == expected_hash

    def test_each_registration_gets_unique_vault_id(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        r1 = EvidenceAssuranceProtocol.register_evidence("a", "op")
        r2 = EvidenceAssuranceProtocol.register_evidence("a", "op")
        assert r1["vault_id"] != r2["vault_id"]


class TestVerifyExactQuote:
    def test_exact_quote_present_returns_true(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            "MinimumPasswordLength: 14", "op"
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "MinimumPasswordLength: 14"
        )

    def test_missing_quote_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence("real payload", "op")
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "hallucinated content"
        )

    def test_nonexistent_vault_id_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            "00000000-0000-0000-0000-000000000000", "anything"
        )

    def test_path_traversal_attempt_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            "../../../etc/passwd", "root"
        )

    def test_sibling_prefix_traversal_attempt_returns_false(
        self, tmp_path, monkeypatch
    ):
        vault = tmp_path / "vault"
        sibling = tmp_path / "vault_backup"
        vault.mkdir()
        sibling.mkdir()
        with open(sibling / "leaked.json", "w") as f:
            json.dump(
                {
                    "vault_id": "leaked",
                    "sha256": "unused",
                    "mcp_source": "test",
                    "timestamp": "2026-05-02T00:00:00Z",
                    "raw_payload": "secret marker",
                    "encrypted": False,
                },
                f,
            )

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(vault))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            "../vault_backup/leaked", "secret marker"
        )

    def test_encrypted_vault_verify_works_with_key(self, tmp_path, monkeypatch):
        import base64
        import os as _os

        from swarm.evidence import _build_fernet

        _build_fernet.cache_clear()
        key = base64.urlsafe_b64encode(_os.urandom(32)).decode()
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        result = EvidenceAssuranceProtocol.register_evidence(
            "secret payload data", "op"
        )
        # Vault file should NOT contain plaintext
        import json as _json

        with open(tmp_path / f"{result['vault_id']}.json") as f:
            record = _json.load(f)
        assert "secret payload data" not in record["raw_payload"]
        assert record["encrypted"] is True
        # Verification still works
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "secret payload data"
        )

    def test_encrypted_vault_verify_fails_without_key(self, tmp_path, monkeypatch):
        import base64
        import os as _os

        from swarm.evidence import _build_fernet

        _build_fernet.cache_clear()
        key = base64.urlsafe_b64encode(_os.urandom(32)).decode()
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        result = EvidenceAssuranceProtocol.register_evidence("secret", "op")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
        _build_fernet.cache_clear()
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "secret"
        )

    def test_partial_quote_returns_true(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            '{"Users": [{"UserName": "alice", "MFA_Enabled": "No"}]}', "op"
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], '"UserName": "alice"'
        )


# ─── Wave 0 hardening: hyphenated account IDs + weak-quote rejection ─────────
# Appended in a self-contained block.


class TestHyphenatedAccountIdRedaction:
    def test_hyphenated_account_id_is_redacted(self):
        text = "Account: 1234-5678-9012"
        result = _redact_account_ids(text)
        assert "1234-5678-9012" not in result
        assert "[REDACTED]" in result

    def test_hyphenated_account_id_in_sentence_is_redacted(self):
        text = "The AWS account 1234-5678-9012 owns this resource."
        result = _redact_account_ids(text)
        assert "1234-5678-9012" not in result

    def test_bare_and_hyphenated_ids_both_redacted(self):
        text = "old: 123456789012 new: 1234-5678-9012"
        result = _redact_account_ids(text)
        assert result.count("[REDACTED]") == 2


class TestVerifyExactQuoteWeakInput:
    def test_empty_quote_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            "this is a valid quote for testing", "op"
        )
        assert not EvidenceAssuranceProtocol.verify_exact_quote(result["vault_id"], "")

    def test_whitespace_only_quote_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            "this is a valid quote for testing", "op"
        )
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "    "
        )

    def test_too_short_quote_returns_false(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            "this is a valid quote for testing", "op"
        )
        # "evidence" is 8 chars (the minimum); anything shorter is rejected
        # even though it is technically a substring of the payload.
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "eviden"
        )

    @pytest.mark.parametrize(
        "quote",
        [" " * 14 + '"users": 60', '"users":' + " " * 10 + "60", "\n" * 20 + "6"],
    )
    def test_whitespace_does_not_count_towards_the_minimum(
        self, quote, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        record = EvidenceAssuranceProtocol.register_evidence(quote, "aws.test")
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            record["vault_id"], quote
        )

    def test_minimum_length_quote_still_works(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence(
            "this is a valid quote for testing", "op"
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "this is a valid quote for testing"
        )


class TestEncryptedVaultKeyedDigest:
    """With encryption on, the stored digest must be keyed, so a guessable
    payload can't be confirmed from the vault file without the key."""

    @staticmethod
    def _enable_encryption(tmp_path, monkeypatch):
        import base64
        import os as _os

        from swarm.evidence import _build_fernet

        _build_fernet.cache_clear()
        key = base64.urlsafe_b64encode(_os.urandom(32)).decode()
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        return key

    @staticmethod
    def _read(tmp_path, vault_id):
        with open(tmp_path / f"{vault_id}.json") as f:
            return json.load(f)

    def test_encrypted_record_stores_hmac_not_plain_sha256(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        payload = '{"MinimumPasswordLength": 14}'
        result = EvidenceAssuranceProtocol.register_evidence(payload, "op")

        record = self._read(tmp_path, result["vault_id"])
        plain_hash = hashlib.sha256(payload.encode()).hexdigest()
        assert "sha256" not in record
        assert len(record["hmac_sha256"]) == 64
        assert plain_hash not in json.dumps(record)
        assert result["hmac_sha256"] == record["hmac_sha256"]

    def test_hmac_depends_on_key(self, tmp_path, monkeypatch):
        from swarm.evidence import _keyed_digest

        key_a = self._enable_encryption(tmp_path, monkeypatch)
        key_b = self._enable_encryption(tmp_path, monkeypatch)
        assert _keyed_digest("same payload", key_a) != _keyed_digest(
            "same payload", key_b
        )

    def test_encrypted_record_verifies(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        result = EvidenceAssuranceProtocol.register_evidence(
            "MFA enabled for user alice", "op"
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "MFA enabled for user alice"
        )

    def test_tampered_hmac_fails_verification(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        result = EvidenceAssuranceProtocol.register_evidence(
            "MFA enabled for user alice", "op"
        )
        path = tmp_path / f"{result['vault_id']}.json"
        record = self._read(tmp_path, result["vault_id"])
        record["hmac_sha256"] = "0" * 64
        path.write_text(json.dumps(record))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            result["vault_id"], "MFA enabled for user alice"
        )

    def test_legacy_encrypted_record_with_plain_sha256_still_verifies(
        self, tmp_path, monkeypatch
    ):
        """Records written before the keyed digest existed keep verifying."""
        import uuid

        from swarm.evidence import _get_fernet

        self._enable_encryption(tmp_path, monkeypatch)
        fernet = _get_fernet()
        assert fernet is not None
        payload = "legacy evidence payload"
        vault_id = str(uuid.uuid4())
        (tmp_path / f"{vault_id}.json").write_text(
            json.dumps(
                {
                    "vault_id": vault_id,
                    "sha256": hashlib.sha256(payload.encode()).hexdigest(),
                    "mcp_source": "op",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "raw_payload": fernet.encrypt(payload.encode()).decode("ascii"),
                    "encrypted": True,
                }
            )
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(vault_id, payload)

    def test_unencrypted_record_still_uses_plain_sha256(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        result = EvidenceAssuranceProtocol.register_evidence("plain payload", "op")
        record = self._read(tmp_path, result["vault_id"])
        assert "hmac_sha256" not in record
        assert record["sha256"] == hashlib.sha256(b"plain payload").hexdigest()


class TestMigrateLegacyDigests:
    """migrate_legacy_digests() re-seals old encrypted records with the HMAC."""

    @staticmethod
    def _enable_encryption(tmp_path, monkeypatch):
        import base64
        import os as _os

        from swarm.evidence import _build_fernet

        _build_fernet.cache_clear()
        key = base64.urlsafe_b64encode(_os.urandom(32)).decode()
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        return key

    @staticmethod
    def _write_legacy_record(tmp_path, payload, stored_sha256=None):
        import uuid

        from swarm.evidence import _get_fernet

        fernet = _get_fernet()
        assert fernet is not None
        vault_id = str(uuid.uuid4())
        (tmp_path / f"{vault_id}.json").write_text(
            json.dumps(
                {
                    "vault_id": vault_id,
                    "sha256": stored_sha256
                    or hashlib.sha256(payload.encode()).hexdigest(),
                    "mcp_source": "op",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "raw_payload": fernet.encrypt(payload.encode()).decode("ascii"),
                    "encrypted": True,
                }
            )
        )
        return vault_id

    @staticmethod
    def _read(tmp_path, vault_id):
        with open(tmp_path / f"{vault_id}.json") as f:
            return json.load(f)

    def test_legacy_record_is_rekeyed_and_plain_hash_removed(
        self, tmp_path, monkeypatch
    ):
        from swarm.evidence import _keyed_digest

        key = self._enable_encryption(tmp_path, monkeypatch)
        payload = '{"MinimumPasswordLength": 14}'
        vault_id = self._write_legacy_record(tmp_path, payload)

        counts = EvidenceAssuranceProtocol.migrate_legacy_digests()

        record = self._read(tmp_path, vault_id)
        assert counts["migrated"] == 1
        assert "sha256" not in record
        assert record["hmac_sha256"] == _keyed_digest(payload, key)
        assert hashlib.sha256(payload.encode()).hexdigest() not in json.dumps(record)
        assert EvidenceAssuranceProtocol.verify_exact_quote(vault_id, payload)

    def test_keyed_and_unencrypted_records_are_left_alone(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        keyed = EvidenceAssuranceProtocol.register_evidence("keyed payload", "op")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
        plain = EvidenceAssuranceProtocol.register_evidence("plain payload", "op")
        self._enable_encryption(tmp_path, monkeypatch)
        before_plain = (tmp_path / f"{plain['vault_id']}.json").read_text()

        counts = EvidenceAssuranceProtocol.migrate_legacy_digests()

        assert counts["migrated"] == 0
        assert counts["unencrypted"] == 1
        assert (tmp_path / f"{plain['vault_id']}.json").read_text() == before_plain
        # The keyed record was written under a different key, so it counts as
        # already keyed and is not touched.
        assert counts["already_keyed"] == 1
        assert "hmac_sha256" in self._read(tmp_path, keyed["vault_id"])

    def test_corrupted_record_is_not_resealed(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        vault_id = self._write_legacy_record(
            tmp_path, "real payload", stored_sha256="0" * 64
        )
        before = (tmp_path / f"{vault_id}.json").read_text()

        counts = EvidenceAssuranceProtocol.migrate_legacy_digests()

        assert counts == {
            "migrated": 0,
            "already_keyed": 0,
            "unencrypted": 0,
            "failed": 1,
        }
        assert (tmp_path / f"{vault_id}.json").read_text() == before

    def test_migration_is_idempotent(self, tmp_path, monkeypatch):
        self._enable_encryption(tmp_path, monkeypatch)
        self._write_legacy_record(tmp_path, "payload one")

        first = EvidenceAssuranceProtocol.migrate_legacy_digests()
        second = EvidenceAssuranceProtocol.migrate_legacy_digests()

        assert first["migrated"] == 1
        assert second["migrated"] == 0
        assert second["already_keyed"] == 1
        assert not list(tmp_path.glob("*.tmp"))

    def test_requires_encryption_key(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        with pytest.raises(RuntimeError, match="VAULT_ENCRYPTION_KEY"):
            EvidenceAssuranceProtocol.migrate_legacy_digests()

    def test_cli_migrates_and_reports_counts(self, tmp_path, monkeypatch):
        import os as _os
        import subprocess

        self._enable_encryption(tmp_path, monkeypatch)
        self._write_legacy_record(tmp_path, "cli payload")
        src_dir = _os.path.join(_os.path.dirname(__file__), "..", "src")
        env = {**_os.environ, "PYTHONPATH": src_dir}

        proc = subprocess.run(  # noqa: S603 - fixed argv, test-only
            [sys.executable, "-m", "swarm.evidence", "migrate-digests"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout.strip().splitlines()[-1])["migrated"] == 1


# ─── Session binding (a record of one session cannot back another's quote) ───

SID_A = "11111111-1111-4111-8111-111111111111"
SID_B = "22222222-2222-4222-8222-222222222222"
QUOTE = "MinimumPasswordLength: 14"


def _cites(vault_id: str, quote: str = QUOTE) -> SimpleNamespace:
    return SimpleNamespace(
        control_id="CTRL-1",
        vault_id_reference=vault_id,
        exact_quote_from_evidence=quote,
    )


class TestSessionBinding:
    def test_session_id_is_recorded_and_digested(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        rec = EvidenceAssuranceProtocol.register_evidence(QUOTE, "op", session_id=SID_A)
        path = tmp_path / f"{rec['vault_id']}.json"
        stored = json.loads(path.read_text())
        assert stored["metadata"]["session_id"] == SID_A
        # Rebinding the record to another session breaks its digest.
        stored["metadata"]["session_id"] = SID_B
        path.write_text(json.dumps(stored))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            rec["vault_id"], QUOTE, session_id=SID_B
        )

    def test_other_sessions_record_fails_gate_2_check(self, tmp_path, monkeypatch):
        """Adversarial: evidence registered for session B cited by session A."""
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        rec = EvidenceAssuranceProtocol.register_evidence(QUOTE, "op", session_id=SID_B)
        finding = _cites(rec["vault_id"])
        assert unverified_findings([finding], session_id=SID_A) == ["CTRL-1"]
        assert unverified_findings([finding], session_id=SID_B) == []

    def test_legacy_unbound_record_still_verifies(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        vault_id = "33333333-3333-4333-8333-333333333333"
        (tmp_path / f"{vault_id}.json").write_text(
            json.dumps(
                {
                    "vault_id": vault_id,
                    "sha256": hashlib.sha256(QUOTE.encode()).hexdigest(),
                    "mcp_source": "op",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "raw_payload": QUOTE,
                    "encrypted": False,
                }
            )
        )
        assert unverified_findings([_cites(vault_id)], session_id=SID_A) == []

    def test_import_record_bound_via_parameters(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        payload = "prowler summary: s3_bucket_public_access FAIL"
        rec = EvidenceAssuranceProtocol.register_evidence(
            payload, "import", metadata={"parameters": {"session_id": SID_B}}
        )
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            rec["vault_id"], payload, session_id=SID_A
        )
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            rec["vault_id"], payload, session_id=SID_B
        )

    def test_explicit_session_id_binds_records(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        rec = EvidenceAssuranceProtocol.register_evidence(
            "payload text", "op", session_id=SID_A
        )
        outside = EvidenceAssuranceProtocol.register_evidence("payload text", "op")
        bound = json.loads((tmp_path / f"{rec['vault_id']}.json").read_text())
        unbound = json.loads((tmp_path / f"{outside['vault_id']}.json").read_text())
        assert bound["metadata"]["session_id"] == SID_A
        assert "metadata" not in unbound

    def test_flow_gate_2_check_uses_its_session(self, tmp_path, monkeypatch):
        from swarm.audit_flow import AuditFlow

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        rec = EvidenceAssuranceProtocol.register_evidence(QUOTE, "op", session_id=SID_B)
        artifact = SimpleNamespace(findings=[_cites(rec["vault_id"])])
        flow = AuditFlow()
        flow.session_id = SID_A
        assert flow._evidence_rejection(2, artifact) is not None
        flow.session_id = SID_B
        assert flow._evidence_rejection(2, artifact) is None

    def test_cached_and_loaded_flows_are_bound_to_their_session(
        self, tmp_path, monkeypatch
    ):
        from api.job_store import remove_flow, set_flow
        from swarm import session_manager
        from swarm.audit_flow import AuditFlow
        from swarm.state.repository import FlowRepository

        monkeypatch.setattr(
            session_manager, "SESSIONS_PATH", str(tmp_path / "sessions.json")
        )
        flow = AuditFlow()
        set_flow(SID_A, flow)
        assert flow.session_id == SID_A
        remove_flow(SID_A)
        session_manager.save_session(SID_A, "n", "ctx")
        FlowRepository().save(SID_A, flow)
        loaded = FlowRepository().load(SID_A)
        assert loaded is not None and loaded.flow.session_id == SID_A


class TestAtomicVaultWrite:
    def test_failed_write_leaves_no_partial_record(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))

        def fail_replace(*_args, **_kwargs):
            raise OSError("disk full")

        monkeypatch.setattr("swarm.evidence.os.replace", fail_replace)
        with pytest.raises(OSError):
            EvidenceAssuranceProtocol.register_evidence("payload", "op")
        assert list(tmp_path.iterdir()) == []

    def test_migrate_legacy_digests_writes_atomically_with_0600_mode(
        self, tmp_path, monkeypatch
    ):
        import stat

        TestMigrateLegacyDigests._enable_encryption(tmp_path, monkeypatch)
        vault_id = TestMigrateLegacyDigests._write_legacy_record(
            tmp_path, "sensitive payload for mode check"
        )
        counts = EvidenceAssuranceProtocol.migrate_legacy_digests()
        assert counts["migrated"] == 1
        migrated_path = tmp_path / f"{vault_id}.json"
        if os.name == "posix":
            mode = stat.S_IMODE(migrated_path.stat().st_mode)
            assert mode == 0o600
        assert not list(tmp_path.glob("*.tmp"))


class TestVaultMetadata:
    def test_vault_metadata_returns_collected_and_source(self, tmp_path, monkeypatch):
        from swarm.evidence import EvidenceMeta, vault_metadata

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        rec = EvidenceAssuranceProtocol.register_evidence(
            '{"Secret": "do-not-return"}',  # pragma: allowlist secret
            "aws.s3.get_public_access_block",
        )
        meta = vault_metadata(rec["vault_id"])
        assert isinstance(meta, EvidenceMeta)
        assert meta.source == "aws.s3.get_public_access_block"
        assert meta.collected is not None
        assert meta.collected.endswith("+00:00")

    def test_vault_metadata_rejects_invalid_and_missing_ids(
        self, tmp_path, monkeypatch
    ):
        from swarm.evidence import vault_metadata

        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        assert vault_metadata("") is None
        assert vault_metadata("../etc/passwd") is None
        assert vault_metadata("00000000-0000-0000-0000-000000000000") is None


# ── Failed reads ─────────────────────────────────────────────────────────────


class TestFailedLines:
    PAYLOAD = (
        "first line of evidence\nError: AccessDenied on the read\nlast line of evidence"
    )

    def _register(self, monkeypatch, tmp_path, failed_lines):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        return EvidenceAssuranceProtocol.register_evidence(
            self.PAYLOAD, "aws.test", metadata={"failed_lines": failed_lines}
        )["vault_id"]

    def test_quote_touching_a_failed_line_is_refused(self, tmp_path, monkeypatch):
        vid = self._register(monkeypatch, tmp_path, [[2, 2]])
        verify = EvidenceAssuranceProtocol.verify_exact_quote
        assert verify(vid, "first line of evidence")
        assert verify(vid, "last line of evidence")
        assert not verify(vid, "AccessDenied on the read")
        assert not verify(vid, "of evidence\nError: AccessDenied")
        assert not verify(vid, self.PAYLOAD)

    @pytest.mark.parametrize(
        "malformed",
        ["x", 5, None, {}, [5], [[None, 1]], [["1", "1"]], [[0, 0]], [[1]], [[3, 2]]]
        + [[[True, True]], [[True, 2]], [[2.0, 2]]],
        ids=repr,
    )
    def test_malformed_marker_refuses_the_quote(self, malformed, tmp_path, monkeypatch):
        vid = self._register(monkeypatch, tmp_path, malformed)
        for line in self.PAYLOAD.split("\n"):
            assert not EvidenceAssuranceProtocol.verify_exact_quote(vid, line)

    @pytest.mark.parametrize(
        ("metadata", "accepted"),
        [
            (None, True),
            ({}, True),
            ("", False),
            ([], False),
            (0, False),
            (False, False),
        ],
        ids=repr,
    )
    def test_metadata_that_is_not_an_object_refuses_the_quote(
        self, metadata, accepted, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        verify = EvidenceAssuranceProtocol.verify_exact_quote
        vid = EvidenceAssuranceProtocol.register_evidence(self.PAYLOAD, "aws.test")[
            "vault_id"
        ]
        path = tmp_path / f"{vid}.json"
        record = json.loads(path.read_text())
        # Records written before metadata existed have no such key.
        assert "metadata" not in record
        assert verify(vid, "first line of evidence")
        path.write_text(json.dumps(record | {"metadata": metadata}))
        assert verify(vid, "first line of evidence") is accepted

    def test_marker_is_covered_by_the_digest(self, tmp_path, monkeypatch):
        vid = self._register(monkeypatch, tmp_path, [[2, 2]])
        path = tmp_path / f"{vid}.json"
        record = json.loads(path.read_text())
        del record["metadata"]["failed_lines"]
        path.write_text(json.dumps(record))
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            vid, "first line of evidence"
        )
