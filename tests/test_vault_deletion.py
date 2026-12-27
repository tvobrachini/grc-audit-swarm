"""Deletion and retention purge of session-bound evidence vault records."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    make_papers,
    make_racm,
    make_report,
)

from api import reviewer_tokens
from api.exports import ExportContext, _trail_line, report_markdown
from api.job_store import get_flow, set_flow
from swarm import session_manager
from swarm import trail as audit_trail
from swarm.audit_flow import AuditFlow
from swarm.evidence import EvidenceAssuranceProtocol
from swarm.state.repository import FlowRepository

AUTH = {"Authorization": "Bearer test-token"}
KEY = base64.urlsafe_b64encode(b"k" * 32).decode()
TEXT = '{"Buckets": [{"Bucket": "acme-payroll", "Verdict": "PUBLIC"}]}'
QUOTE = '"Verdict": "PUBLIC"'


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    from api.main import app

    return TestClient(app)


def _vault_path(vault_id: str) -> Path:
    return Path(os.environ["EVIDENCE_VAULT_PATH"]) / f"{vault_id}.json"


def _delete(client, url: str, *, json_body=None, params=None, headers=AUTH):
    return client.request("DELETE", url, json=json_body, params=params, headers=headers)


def _register(
    session_id: str | None,
    *,
    text: str = TEXT,
    metadata: dict | None = None,
    source: str = "aws.s3.buckets",
) -> str:
    return EvidenceAssuranceProtocol.register_evidence(
        text, source, metadata=metadata, session_id=session_id
    )["vault_id"]


def _digest(vault_id: str) -> str:
    record = json.loads(_vault_path(vault_id).read_text(encoding="utf-8"))
    return str(record.get("hmac_sha256") or record.get("sha256"))


def _make_session(
    *,
    status: str = "WAITING_HUMAN_GATE_1",
    sid: str | None = None,
    approve_gates: tuple[int, ...] = (),
    vid: str = "",
) -> str:
    sid = sid or str(uuid.uuid4())
    flow = AuditFlow(initial_status=status)
    flow.session_id = sid
    flow.state.prepared_by = "alice"
    flow.state.racm_plan = make_racm()
    audit_trail.append_entry(
        flow.state.approval_trail,
        {
            "gate": "Audit Created",
            "human": "alice",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "action": "audit_created",
            "identity_source": "declared",
        },
    )
    if 1 in approve_gates:
        audit_trail.append_entry(
            flow.state.approval_trail,
            {
                "gate": "Gate 1 (Planning)",
                "human": "bob",
                "timestamp": "2026-01-01T01:00:00+00:00",
                "action": "gate_approval",
                "artifact": "racm_plan",
                "artifact_digest": audit_trail.artifact_digest(flow.state.racm_plan),
                "identity_source": "declared",
            },
        )
    if status != "WAITING_HUMAN_GATE_1" and not (
        status.startswith("ERROR_PHASE_1")
        or status.startswith("QA_REJECTED_PHASE_1")
        or status.startswith("RUNNING_PHASE_1")
    ):
        papers = make_papers()
        if vid:
            papers.findings = [
                papers.findings[0].model_copy(
                    update={
                        "vault_id_reference": vid,
                        "exact_quote_from_evidence": QUOTE,
                    }
                )
            ]
        flow.state.working_papers = papers
    if 2 in approve_gates:
        assert flow.state.working_papers is not None
        audit_trail.append_entry(
            flow.state.approval_trail,
            {
                "gate": "Gate 2 (Fieldwork)",
                "human": "bob",
                "timestamp": "2026-01-01T02:00:00+00:00",
                "action": "gate_approval",
                "artifact": "working_papers",
                "artifact_digest": audit_trail.artifact_digest(
                    flow.state.working_papers
                ),
                "identity_source": "declared",
            },
        )
    if 3 in approve_gates or status == "COMPLETED":
        flow.state.final_report = make_report()
        if 3 in approve_gates:
            audit_trail.append_entry(
                flow.state.approval_trail,
                {
                    "gate": "Gate 3 (Reporting)",
                    "human": "carol",
                    "timestamp": "2026-01-01T03:00:00+00:00",
                    "action": "gate_approval",
                    "artifact": "final_report",
                    "artifact_digest": audit_trail.artifact_digest(
                        flow.state.final_report
                    ),
                    "identity_source": "declared",
                },
            )
    session_manager.save_session(sid, "Vault Del Audit", "ctx", status=status)
    FlowRepository().save(sid, flow)
    set_flow(sid, flow)
    return sid


class TestSingleRecordDeletion:
    @pytest.mark.parametrize(
        ("status", "gates"),
        [
            ("WAITING_HUMAN_GATE_1", ()),
            ("WAITING_HUMAN_GATE_2", (1,)),
            ("ERROR_PHASE_2", (1,)),
            ("QA_REJECTED_PHASE_2", (1,)),
        ],
    )
    def test_pre_gate_2_deletes_record_and_stamps_valid_trail(
        self, client, status, gates
    ):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        expected_digest = _digest(vid)
        _make_session(sid=sid, status=status, approve_gates=gates, vid=vid)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": "bob", "reason": "Re-collecting after role fix"},
        )
        assert resp.status_code == 204
        assert not _vault_path(vid).exists()

        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        last = detail["approval_trail"][-1]
        assert last["gate"] == "Evidence Vault"
        assert last["human"] == "bob"
        assert last["action"] == "evidence_deleted"
        assert last["vault_id"] == vid
        assert last["digest"] == expected_digest
        assert last["reason"] == "Re-collecting after role fix"
        assert last["identity_source"] == "declared"

        verify = client.get(f"/api/sessions/{sid}/trail/verify", headers=AUTH).json()
        assert verify["ok"] is True
        assert verify["status"] == "ok"

    def test_query_params_are_not_accepted_for_evidence_delete_or_purge(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        r1 = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            params={"deleted_by": "bob", "reason": "Sensitive reason text"},
        )
        r2 = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            params={"deleted_by": "bob", "reason": "Sensitive reason text"},
        )
        assert r1.status_code == 422
        assert r2.status_code == 422
        assert _vault_path(vid).exists()

    def test_encrypted_record_deletes_without_key_and_records_hmac(
        self, client, monkeypatch
    ):
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
        sid = str(uuid.uuid4())
        vid = _register(sid)
        expected_digest = _digest(vid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_2", approve_gates=(1,))

        # Key removed later — retention/deletion still works on envelope metadata
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": "bob"},
        )
        assert resp.status_code == 204
        assert not _vault_path(vid).exists()

        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["approval_trail"][-1]["digest"] == expected_digest

    def test_redacts_secrets_in_reason(self, client):
        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_2", approve_gates=(1,))

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={
                "deleted_by": "bob",
                "reason": f"leaked key {fake_key} in dump",
            },
        )
        assert resp.status_code == 204
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert fake_key not in detail["approval_trail"][-1]["reason"]
        assert "[REDACTED]" in detail["approval_trail"][-1]["reason"]

    def test_404_same_for_cross_session_unbound_malformed_and_missing(self, client):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        other_vid = _register(other)
        unbound_vid = _register(None)
        broken_vid = _register(sid)
        _vault_path(broken_vid).write_text("{", encoding="utf-8")
        missing_vid = str(uuid.uuid4())
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_2", approve_gates=(1,))

        for vid in (other_vid, unbound_vid, broken_vid, missing_vid, "not-a-uuid"):
            resp = _delete(
                client,
                f"/api/sessions/{sid}/evidence/{vid}",
                json_body={"deleted_by": "bob"},
            )
            assert (resp.status_code, resp.json()) == (404, {"detail": "Not Found"}), (
                vid
            )

        assert _vault_path(other_vid).exists()
        assert _vault_path(unbound_vid).exists()
        assert _vault_path(broken_vid).exists()

    @pytest.mark.parametrize(
        ("status", "gates"),
        [
            ("WAITING_HUMAN_GATE_3", (1, 2)),
            ("COMPLETED", (1, 2, 3)),
            ("RUNNING_PHASE_1", ()),
            ("RUNNING_PHASE_2", (1,)),
            ("RUNNING_PHASE_3", (1, 2)),
            ("ERROR_PHASE_3", (1, 2)),
            ("QA_REJECTED_PHASE_3", (1, 2)),
        ],
    )
    def test_409_post_gate_2_completed_or_running(self, client, status, gates):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status=status, approve_gates=gates, vid=vid)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": "bob"},
        )
        assert resp.status_code == 409
        assert _vault_path(vid).exists()

    @pytest.mark.parametrize("deleted_by", ["", "   ", "!!!"])
    def test_422_blank_or_punctuation_deleted_by(self, client, deleted_by):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": deleted_by},
        )
        assert resp.status_code == 422
        assert _vault_path(vid).exists()

    def test_requires_api_token(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": "bob"},
            headers={},
        )
        assert resp.status_code == 401
        assert _vault_path(vid).exists()

    def test_save_failure_after_unlink_returns_503_and_logs(self, client, caplog):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        digest = _digest(vid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_2", approve_gates=(1,))

        with (
            patch(
                "api.routers.sessions._repo.save",
                side_effect=RuntimeError("disk full"),
            ),
            caplog.at_level("ERROR"),
        ):
            resp = _delete(
                client,
                f"/api/sessions/{sid}/evidence/{vid}",
                json_body={"deleted_by": "bob"},
            )
        assert resp.status_code == 503
        assert "already deleted" in resp.json()["detail"].lower()
        assert "do not retry" in resp.json()["detail"].lower()
        assert not _vault_path(vid).exists()
        assert vid in caplog.text and digest in caplog.text and sid in caplog.text

    def test_symlink_target_is_not_deleted(self, client):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        target_vid = _register(other)
        link_vid = str(uuid.uuid4())
        os.symlink(_vault_path(target_vid), _vault_path(link_vid))
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{link_vid}",
            json_body={"deleted_by": "bob"},
        )
        assert resp.status_code == 404
        assert _vault_path(target_vid).exists()

    def test_replaced_inode_during_inspection_refuses_unlink(self, monkeypatch):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        vid = _register(sid)
        target = _vault_path(vid)
        real_load = json.load

        def swap_after_read(fp):
            data = real_load(fp)
            replacement = target.with_suffix(".swap")
            replacement.write_text(
                json.dumps(
                    {
                        "vault_id": vid,
                        "sha256": "f" * 64,
                        "raw_payload": "other",
                        "metadata": {"session_id": other},
                    }
                ),
                encoding="utf-8",
            )
            os.replace(replacement, target)
            return data

        monkeypatch.setattr("swarm.evidence.json.load", swap_after_read)
        assert EvidenceAssuranceProtocol.delete_record(vid, session_id=sid) is None
        assert target.exists()
        assert (
            json.loads(target.read_text(encoding="utf-8"))["metadata"]["session_id"]
            == other
        )

    @pytest.mark.parametrize(
        ("owner_sid", "attacker_sid"),
        [
            (
                "00000000-0000-4000-8000-123456789012",
                "00000000-1111-4222-9333-999999999999",
            ),
            ("999999999999", "123456789012"),
        ],
    )
    def test_redacted_account_id_collision_cannot_delete_record(
        self, owner_sid, attacker_sid
    ):
        vid = _register(None, metadata={"parameters": {"session_id": owner_sid}})
        # Exact match must refuse redacted/ambiguous metadata.parameters.session_id
        assert (
            EvidenceAssuranceProtocol.delete_record(vid, session_id=attacker_sid)
            is None
        )
        assert (
            EvidenceAssuranceProtocol.delete_record(vid, session_id=owner_sid) is None
        )
        assert _vault_path(vid).exists()

    def test_blank_and_redacted_placeholder_session_id_refused(self):
        vid = _register("[REDACTED]")
        assert (
            EvidenceAssuranceProtocol.delete_record(vid, session_id="[REDACTED]")
            is None
        )
        assert EvidenceAssuranceProtocol.delete_record(vid, session_id="   ") is None
        assert _vault_path(vid).exists()


class TestBulkRetentionPurge:
    def test_completed_audit_purge_deletes_only_bound_records_and_stamps_trail(
        self, client
    ):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        other_vid = _register(other)
        unbound_vid = _register(None)
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3), vid=v1)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={
                "deleted_by": "carol",
                "reason": "Retention expired per policy RET-2026",
            },
        )
        assert resp.status_code == 200
        expected_ids = sorted([v1, v2])
        assert resp.json() == {"deleted_count": 2, "vault_ids": expected_ids}
        assert not _vault_path(v1).exists()
        assert not _vault_path(v2).exists()
        assert _vault_path(other_vid).exists()
        assert _vault_path(unbound_vid).exists()

        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        last = detail["approval_trail"][-1]
        assert last["gate"] == "Evidence Vault"
        assert last["human"] == "carol"
        assert last["action"] == "evidence_purged"
        assert last["deleted_count"] == "2"
        assert (
            last["vault_ids_sha256"]
            == hashlib.sha256("\n".join(expected_ids).encode("utf-8")).hexdigest()
        )
        assert last["reason"] == "Retention expired per policy RET-2026"

        verify = client.get(f"/api/sessions/{sid}/trail/verify", headers=AUTH).json()
        assert verify["ok"] is True
        assert verify["status"] == "ok"

    def test_draft_before_gate_1_approval_allows_purge(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "alice", "reason": "Wrong account collected"},
        )
        assert resp.status_code == 200
        assert resp.json() == {"deleted_count": 1, "vault_ids": [vid]}
        assert not _vault_path(vid).exists()

    def test_purge_with_no_records_does_not_stamp_trail(self, client):
        sid = str(uuid.uuid4())
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3))
        before = client.get(f"/api/sessions/{sid}", headers=AUTH).json()[
            "approval_trail"
        ]

        with patch("api.routers.evidence._save_action") as mock_save:
            resp = _delete(
                client,
                f"/api/sessions/{sid}/evidence",
                json_body={
                    "deleted_by": "carol",
                    "reason": "Client offboarding complete",
                },
            )
        assert resp.status_code == 200
        assert resp.json() == {"deleted_count": 0, "vault_ids": []}
        mock_save.assert_not_called()
        after = client.get(f"/api/sessions/{sid}", headers=AUTH).json()[
            "approval_trail"
        ]
        assert after == before

    def test_purge_save_failure_logs_every_unlinked_id_and_digest(self, client, caplog):
        sid = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        d1 = _digest(v1)
        d2 = _digest(v2)
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3), vid=v1)

        with (
            patch(
                "api.routers.sessions._repo.save",
                side_effect=RuntimeError("disk full"),
            ),
            caplog.at_level("ERROR"),
        ):
            resp = _delete(
                client,
                f"/api/sessions/{sid}/evidence",
                json_body={"deleted_by": "carol", "reason": "Retention expired"},
            )
        assert resp.status_code == 503
        assert "already deleted" in resp.json()["detail"].lower()
        assert "do not retry" in resp.json()["detail"].lower()
        assert not _vault_path(v1).exists()
        assert not _vault_path(v2).exists()
        for token in (v1, d1, v2, d2):
            assert token in caplog.text

    def test_purge_refuses_legacy_completed_without_gate_3_approval(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2), vid=vid)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "carol", "reason": "Retention expired"},
        )
        assert resp.status_code == 409
        assert "gate 3" in resp.json()["detail"].lower()
        assert _vault_path(vid).exists()

    def test_purge_reports_skipped_unreadable_records(self, client):
        sid = str(uuid.uuid4())
        good_vid = _register(sid)
        broken_vid = _register(sid)
        _vault_path(broken_vid).write_text("{", encoding="utf-8")
        _make_session(
            sid=sid, status="COMPLETED", approve_gates=(1, 2, 3), vid=good_vid
        )

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "carol", "reason": "Retention expired"},
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "deleted_count": 1,
            "vault_ids": [good_vid],
            "skipped_unreadable_count": 1,
        }
        assert not _vault_path(good_vid).exists()
        assert _vault_path(broken_vid).exists()

    def test_delete_session_records_continues_past_oserror(self, monkeypatch):
        sid = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        first_vid, second_vid = sorted([v1, v2])
        real_unlink = os.unlink

        def flaky_unlink(path, *, dir_fd=None):
            if path == f"{first_vid}.json":
                raise PermissionError(13, "Permission denied", path)
            return real_unlink(path, dir_fd=dir_fd)

        monkeypatch.setattr("swarm.evidence.os.unlink", flaky_unlink)
        failed: list[dict[str, str]] = []
        deleted = EvidenceAssuranceProtocol.delete_session_records(sid, failed=failed)
        assert [d["vault_id"] for d in deleted] == [second_vid]
        assert [f["vault_id"] for f in failed] == [first_vid]
        assert _vault_path(first_vid).exists()
        assert not _vault_path(second_vid).exists()

    def test_purge_partial_oserror_reports_failed_count(self, client, monkeypatch):
        sid = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        first_vid, second_vid = sorted([v1, v2])
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3), vid=v1)
        real_unlink = os.unlink

        def flaky_unlink(path, *, dir_fd=None):
            if path == f"{first_vid}.json":
                raise PermissionError(13, "Permission denied", path)
            return real_unlink(path, dir_fd=dir_fd)

        monkeypatch.setattr("swarm.evidence.os.unlink", flaky_unlink)
        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "carol", "reason": "Retention expired"},
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "deleted_count": 1,
            "vault_ids": [second_vid],
            "failed_count": 1,
        }
        assert _vault_path(first_vid).exists()
        assert not _vault_path(second_vid).exists()

    @pytest.mark.parametrize(
        ("status", "gates"),
        [
            ("WAITING_HUMAN_GATE_2", (1,)),
            ("WAITING_HUMAN_GATE_3", (1, 2)),
            ("RUNNING_PHASE_1", ()),
            ("RUNNING_PHASE_2", (1,)),
            ("RUNNING_PHASE_3", (1, 2)),
            ("ERROR_PHASE_2", (1,)),
            ("ERROR_PHASE_3", (1, 2)),
            ("QA_REJECTED_PHASE_2", (1,)),
            ("QA_REJECTED_PHASE_3", (1, 2)),
        ],
    )
    def test_mid_review_and_running_refused_409(self, client, status, gates):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status=status, approve_gates=gates, vid=vid)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "bob", "reason": "Retention purge"},
        )
        assert resp.status_code == 409
        assert _vault_path(vid).exists()

    @pytest.mark.parametrize("reason", ["", "   ", "..."])
    def test_422_blank_or_punctuation_reason(self, client, reason):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3), vid=vid)

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "carol", "reason": reason},
        )
        assert resp.status_code == 422
        assert _vault_path(vid).exists()

    def test_legacy_import_bound_in_parameters_is_deleted(self, client):
        sid = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
        vid = _register(None, metadata={"parameters": {"session_id": sid}})
        _make_session(sid=sid, status="COMPLETED", approve_gates=(1, 2, 3))

        resp = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "carol", "reason": "Client offboarding"},
        )
        assert resp.status_code == 200
        assert resp.json() == {"deleted_count": 1, "vault_ids": [vid]}
        assert not _vault_path(vid).exists()


class TestAuthAndOriginChecks:
    def test_reviewer_tokens_enforced_on_both_delete_routes(
        self, client, tmp_path, monkeypatch
    ):
        tokens_file = tmp_path / "reviewers.json"
        token = reviewer_tokens.add_reviewer(tokens_file, "Bob Reviewer")
        monkeypatch.setenv(reviewer_tokens.ENV_VAR, str(tokens_file))

        sid = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        # Single delete: missing token -> 401
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{v1}",
            json_body={"deleted_by": "Bob Reviewer"},
        )
        assert r.status_code == 401
        assert r.json()["code"] == "reviewer_token_missing"

        # Single delete: mismatched name -> 403
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{v1}",
            json_body={"deleted_by": "Someone Else"},
            headers={**AUTH, "X-Reviewer-Token": token},
        )
        assert r.status_code == 403
        assert r.json()["code"] == "reviewer_name_mismatch"

        # Bulk purge: missing token -> 401
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "Bob Reviewer", "reason": "Cleanup"},
        )
        assert r.status_code == 401
        assert r.json()["code"] == "reviewer_token_missing"

        # Bulk purge: mismatched name -> 403
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "Someone Else", "reason": "Cleanup"},
            headers={**AUTH, "X-Reviewer-Token": token},
        )
        assert r.status_code == 403
        assert r.json()["code"] == "reviewer_name_mismatch"

        # Single delete with valid token succeeds & stamps authenticated
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{v1}",
            json_body={"deleted_by": "Bob Reviewer"},
            headers={**AUTH, "X-Reviewer-Token": token},
        )
        assert r.status_code == 204
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        last = detail["approval_trail"][-1]
        assert last["human"] == "Bob Reviewer"
        assert last["identity_source"] == "authenticated"

        # Bulk purge with valid token succeeds & stamps authenticated
        r = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"reason": "Final cleanup"},
            headers={**AUTH, "X-Reviewer-Token": token},
        )
        assert r.status_code == 200
        assert r.json() == {"deleted_count": 1, "vault_ids": [v2]}
        detail = client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        last = detail["approval_trail"][-1]
        assert last["human"] == "Bob Reviewer"
        assert last["identity_source"] == "authenticated"

    def test_cross_site_origin_refused(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")
        headers = {**AUTH, "Origin": "https://evil.example"}

        r1 = _delete(
            client,
            f"/api/sessions/{sid}/evidence/{vid}",
            json_body={"deleted_by": "alice"},
            headers=headers,
        )
        r2 = _delete(
            client,
            f"/api/sessions/{sid}/evidence",
            json_body={"deleted_by": "alice", "reason": "Cleanup"},
            headers=headers,
        )
        assert r1.status_code == 403 and r1.json()["code"] == "origin_not_allowed"
        assert r2.status_code == 403 and r2.json()["code"] == "origin_not_allowed"
        assert _vault_path(vid).exists()


class TestDraftSessionDeleteCleanup:
    def test_default_deletes_bound_vault_records(self, client):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        vid = _register(sid)
        other_vid = _register(other)
        unbound_vid = _register(None)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = client.delete(
            f"/api/sessions/{sid}",
            params={"deleted_by": "alice"},
            headers=AUTH,
        )
        assert resp.status_code == 204
        assert not _vault_path(vid).exists()
        assert _vault_path(other_vid).exists()
        assert _vault_path(unbound_vid).exists()

    def test_opt_out_keeps_bound_vault_records(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")

        resp = client.delete(
            f"/api/sessions/{sid}",
            params={"deleted_by": "alice", "delete_evidence": "false"},
            headers=AUTH,
        )
        assert resp.status_code == 204
        assert _vault_path(vid).exists()

    def test_missing_session_does_not_delete_vault_records(self, client):
        ghost_sid = str(uuid.uuid4())
        orphan_vid = _register(ghost_sid)

        resp = client.delete(
            f"/api/sessions/{ghost_sid}",
            params={"deleted_by": "alice"},
            headers=AUTH,
        )
        assert resp.status_code == 204
        assert _vault_path(orphan_vid).exists()

    def test_vault_cleanup_failure_returns_500_and_removes_flow(self, client):
        sid = str(uuid.uuid4())
        _register(sid)
        _make_session(sid=sid, status="WAITING_HUMAN_GATE_1")
        assert get_flow(sid) is not None

        with patch(
            "api.routers.sessions.EvidenceAssuranceProtocol.delete_session_records",
            side_effect=OSError("disk error"),
        ):
            resp = client.delete(
                f"/api/sessions/{sid}",
                params={"deleted_by": "alice"},
                headers=AUTH,
            )
        assert resp.status_code == 500
        assert "failed to delete" in resp.json()["detail"].lower()
        assert get_flow(sid) is None


class TestEvidenceCliAndHelpers:
    def test_delete_session_records_rejects_blank(self):
        with pytest.raises(ValueError):
            EvidenceAssuranceProtocol.delete_session_records("")

    def test_cli_delete_session(self):
        sid = str(uuid.uuid4())
        other = str(uuid.uuid4())
        v1 = _register(sid)
        v2 = _register(sid)
        other_vid = _register(other)
        unbound_vid = _register(None)
        Path(session_manager.SESSIONS_PATH).write_text("{}", encoding="utf-8")

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        proc = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        assert data == {
            "deleted_count": 2,
            "vault_ids": sorted([v1, v2]),
            "failed_count": 0,
            "skipped_unreadable_count": 0,
        }
        assert "not recorded in the approval trail" in proc.stderr.lower()
        assert not _vault_path(v1).exists()
        assert not _vault_path(v2).exists()
        assert _vault_path(other_vid).exists()
        assert _vault_path(unbound_vid).exists()

    @pytest.mark.parametrize("flag", ["--help", "-h"])
    def test_cli_delete_session_help(self, flag):
        env = {**os.environ, "PYTHONPATH": "src"}
        proc = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", flag],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0
        assert "usage:" in (proc.stdout + proc.stderr).lower()

    def test_cli_delete_session_rejects_unknown_flag(self):
        env = {**os.environ, "PYTHONPATH": "src"}
        proc = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", "--bogus"],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0

    def test_cli_delete_session_refuses_active_session_without_force(self):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(
            sid=sid, status="WAITING_HUMAN_GATE_2", approve_gates=(1,), vid=vid
        )

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        refused = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert _vault_path(vid).exists()
        assert "--force" in (refused.stdout + refused.stderr)

        forced = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", "--force", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert json.loads(forced.stdout) == {
            "deleted_count": 1,
            "vault_ids": [vid],
            "failed_count": 0,
            "skipped_unreadable_count": 0,
        }
        assert "not recorded in the approval trail" in forced.stderr.lower()
        assert not _vault_path(vid).exists()

    def test_cli_delete_session_missing_arg_fails(self):
        env = {**os.environ, "PYTHONPATH": "src"}
        proc = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session"],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0

    def test_cli_delete_session_refuses_running_phase_1_without_force(self):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _make_session(sid=sid, status="RUNNING_PHASE_1", approve_gates=(), vid=vid)

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        refused = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert _vault_path(vid).exists()
        assert "--force" in (refused.stdout + refused.stderr)

    @pytest.mark.parametrize("bad_json", ["[]", '"x"', "123"])
    def test_cli_delete_session_refuses_non_dict_sessions_file_without_force(
        self, bad_json
    ):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        Path(session_manager.SESSIONS_PATH).write_text(bad_json, encoding="utf-8")

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        refused = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert _vault_path(vid).exists()
        assert "--force" in (refused.stdout + refused.stderr)

    def test_cli_delete_session_refuses_missing_sessions_file_without_force(
        self, tmp_path
    ):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        missing = tmp_path / "does_not_exist.json"

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": str(missing),
        }
        refused = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert _vault_path(vid).exists()
        assert "--force" in (refused.stdout + refused.stderr)

    def test_cli_delete_session_refuses_malformed_entry_without_force(self):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        Path(session_manager.SESSIONS_PATH).write_text(
            json.dumps({sid: "not-an-object"}), encoding="utf-8"
        )

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        refused = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert _vault_path(vid).exists()
        assert "--force" in (refused.stdout + refused.stderr)

    def test_cli_delete_session_exits_nonzero_on_skipped_unreadable(self):
        sid = str(uuid.uuid4())
        good_vid = _register(sid)
        broken_vid = _register(sid)
        _vault_path(broken_vid).write_text("{", encoding="utf-8")
        Path(session_manager.SESSIONS_PATH).write_text("{}", encoding="utf-8")

        env = {
            **os.environ,
            "PYTHONPATH": "src",
            "SESSIONS_PATH": session_manager.SESSIONS_PATH,
        }
        proc = subprocess.run(
            [sys.executable, "-m", "swarm.evidence", "delete-session", sid],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1
        assert json.loads(proc.stdout) == {
            "deleted_count": 1,
            "vault_ids": [good_vid],
            "failed_count": 0,
            "skipped_unreadable_count": 1,
        }
        assert not _vault_path(good_vid).exists()
        assert _vault_path(broken_vid).exists()

    def test_delete_record_opens_with_nonblock_and_refuses_fifo(self, monkeypatch):
        sid = str(uuid.uuid4())
        fifo_vid = str(uuid.uuid4())
        fifo_path = _vault_path(fifo_vid)
        fifo_path.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(fifo_path)
        seen_flags: list[int] = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if path == f"{fifo_vid}.json":
                seen_flags.append(flags)
                if not (flags & getattr(os, "O_NONBLOCK", 0)):
                    raise AssertionError("O_NONBLOCK missing on vault record open")
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr("swarm.evidence.os.open", spy_open)
        assert EvidenceAssuranceProtocol.delete_record(fifo_vid, session_id=sid) is None
        assert seen_flags
        assert seen_flags[0] & os.O_NONBLOCK
        assert fifo_path.exists()


class TestExportTrailRendering:
    def test_trail_line_and_report_render_vault_events(self):
        vid = str(uuid.uuid4())
        deleted_entry = {
            "gate": "Evidence Vault",
            "human": "bob",
            "timestamp": "2026-01-02T00:00:00+00:00",
            "action": "evidence_deleted",
            "vault_id": vid,
            "digest": "a" * 64,
            "reason": "Re-collection",
            "identity_source": "authenticated",
        }
        purged_entry = {
            "gate": "Evidence Vault",
            "human": "carol",
            "timestamp": "2026-01-03T00:00:00+00:00",
            "action": "evidence_purged",
            "deleted_count": "3",
            "failed_count": "1",
            "vault_ids_sha256": "b" * 64,
            "reason": "Retention expired",
            "identity_source": "declared",
        }
        dline = _trail_line(deleted_entry)
        assert "(evidence_deleted)" in dline
        assert vid in dline
        assert "a" * 12 in dline
        assert "reason: Re-collection" in dline

        pline = _trail_line(purged_entry)
        assert "(evidence_purged)" in pline
        assert "3 vault record(s), 1 failed" in pline
        assert "b" * 12 in pline
        assert "reason: Retention expired" in pline

        md = report_markdown(
            make_report(),
            [deleted_entry, purged_entry],
            ExportContext(
                session_id="s1",
                session_name="Test",
                status="COMPLETED",
                approvals=frozenset({1, 2, 3}),
            ),
        )
        assert vid in md
        assert "3 vault record(s), 1 failed" in md
