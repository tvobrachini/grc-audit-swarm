"""Reading a cited evidence record: GET /api/sessions/{id}/evidence/{vault_id}
and the evidence export, against the real vault in the test's temp dir."""

import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    make_papers,
    make_racm,
    make_report,
)

from api.job_store import remove_flow, set_flow
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.demo import demo_working_papers
from swarm.evidence import WHOLE_LINES, EvidenceAssuranceProtocol
from swarm.state.repository import FlowRepository

AUTH = {"Authorization": "Bearer test-token"}
NOT_FOUND = {"detail": "Not Found"}
KEY = base64.urlsafe_b64encode(b"k" * 32).decode()

TEXT = """{
  "Buckets": [
    {
      "Bucket": "acme-payroll-2026",
      "Verdict": "PUBLIC",
      "AclError": "AccessDenied"
    }
  ],
  "Summary": "1 of 1 buckets — não público: 0 — account 123456789012"
}"""
QUOTE = '"Verdict": "PUBLIC"'
METADATA = {
    "tool": "list_public_s3_buckets",
    "operation": "s3:ListBuckets, sts:GetCallerIdentity",
    "app_version": "0.2.0",
    "region": "us-east-1",
    "caller_identity": "arn:aws:iam::123456789012:user/auditor",
    "collection_status": "partial",
    "failed_lines": [[6, 6], [9, 9]],
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    from api.main import app

    return TestClient(app)


def _register(sid=None, text=TEXT, metadata=METADATA, source="aws.s3.buckets") -> str:
    return EvidenceAssuranceProtocol.register_evidence(
        text, source, metadata=metadata, session_id=sid
    )["vault_id"]


def _audit(*citations, status="WAITING_HUMAN_GATE_2", sid=None, cache=True) -> str:
    """An audit whose findings cite (control, vault ID, quote)."""
    sid = sid or str(uuid.uuid4())
    papers = make_papers()
    papers.findings = [
        papers.findings[0].model_copy(
            update={
                "control_id": control,
                "vault_id_reference": vault_id,
                "exact_quote_from_evidence": quote,
            }
        )
        for control, vault_id, quote in citations
    ]
    flow = AuditFlow(initial_status=status)
    flow.state.racm_plan = make_racm()
    flow.state.working_papers = papers
    flow.state.approval_trail = [
        {"gate": "Gate 1 (Planning)", "human": "alice", "action": "gate_approval"}
    ]
    session_manager.save_session(sid, "S3 audit", "ctx")
    FlowRepository().save(sid, flow)
    if cache:
        set_flow(sid, flow)
    else:
        remove_flow(sid)
    return sid


def _completed(*citations, sid=None) -> str:
    """The same audit with a report, approved through Gate 3."""
    sid = _audit(*citations, sid=sid, status="COMPLETED")
    flow = FlowRepository().load(sid).flow  # type: ignore[union-attr]
    flow.state.final_report = make_report()
    flow.state.approval_trail.extend(
        [
            {"gate": "Gate 2 (Fieldwork)", "human": "bob", "action": "gate_approval"},
            {"gate": "Gate 3 (Reporting)", "human": "carol", "action": "gate_approval"},
        ]
    )
    set_flow(sid, flow)
    return sid


def _path(vault_id: str) -> Path:
    return Path(os.environ["EVIDENCE_VAULT_PATH"]) / f"{vault_id}.json"


def _change(vault_id: str, **fields) -> None:
    record = json.loads(_path(vault_id).read_text())
    _path(vault_id).write_text(json.dumps(record | fields))


def _get(client, sid, vault_id, headers=AUTH):
    return client.get(f"/api/sessions/{sid}/evidence/{vault_id}", headers=headers)


class TestEvidenceRecord:
    @pytest.mark.parametrize("cache", [True, False])
    def test_returns_the_record_and_what_cites_it(self, client, cache):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(
            ("CTRL-01", vid, QUOTE),
            ("CTRL-02", vid, '"AclError": "AccessDenied"'),
            ("CTRL-03", str(uuid.uuid4()), QUOTE),
            sid=sid,
            cache=cache,
        )
        r = _get(client, sid, vid)
        assert r.status_code == 200
        assert r.headers["cache-control"] == "no-store"
        body = r.json()
        stored = json.loads(_path(vid).read_text())
        assert body.pop("collected_at") == stored["timestamp"]
        assert body == {
            "vault_id": vid,
            "verified": True,
            "problem": None,
            "text": TEXT.replace("123456789012", "[REDACTED]"),
            "source": "aws.s3.buckets",
            "operation": "s3:ListBuckets, sts:GetCallerIdentity",
            "region": "us-east-1",
            "caller_identity": "arn:aws:iam::[REDACTED]:user/auditor",
            "collection_status": "partial",
            "failed_lines": [[6, 6], [9, 9]],
            "digest": stored["sha256"],
            "digest_algorithm": "sha256",
            "citations": [
                {"control_id": "CTRL-01", "quote": QUOTE, "quote_lines": [[5, 5]]},
                {
                    "control_id": "CTRL-02",
                    "quote": '"AclError": "AccessDenied"',
                    "quote_lines": [],
                },
            ],
        }

    def test_same_404_for_every_record_that_is_not_the_audits(self, client):
        sid = _audit(("CTRL-01", "", ""))
        other = _audit(("CTRL-01", "", ""))
        unbound = _register()
        broken = _register()
        _path(broken).write_text("{")
        for vid in (
            _register(other),
            unbound,
            broken,
            str(uuid.uuid4()),
            "not-an-id",
            "..%2F..%2Fsecrets",
            f"{unbound}%0A",
            f"%0A{unbound}",
            f"{unbound}.json",
        ):
            r = _get(client, sid, vid)
            assert (r.status_code, r.json()) == (404, NOT_FOUND), vid

    def test_another_audits_record_stays_hidden_when_a_finding_cites_it(self, client):
        vid = _register(_audit(("CTRL-01", "", "")))
        r = _get(client, _audit(("CTRL-01", vid, QUOTE)), vid)
        assert (r.status_code, r.json()) == (404, NOT_FOUND)

    def test_needs_the_api_token_and_a_known_audit(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        assert _get(client, sid, vid, headers={}).status_code == 401
        assert _get(client, "nope", vid).status_code == 404

    def test_the_vault_cannot_be_listed_or_changed(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        url = f"/api/sessions/{sid}/evidence"
        assert client.get(url, headers=AUTH).status_code == 405
        for method in ("POST", "PUT", "PATCH"):
            r = client.request(method, f"{url}/{vid}", headers=AUTH)
            assert r.status_code == 405

    def test_older_record_opens_only_for_the_audit_that_cites_it(self, client):
        vid = _register(metadata=None)
        body = _get(client, _audit(("CTRL-01", vid, QUOTE)), vid).json()
        assert body["verified"] is True
        assert body["operation"] is body["region"] is body["caller_identity"] is None
        assert body["collection_status"] is None
        assert body["failed_lines"] == []

    def test_import_bound_only_in_its_parameters(self, client):
        # As the API wrote imports before metadata.session_id, account ID
        # redaction included.
        sid = "00000000-0000-4000-8000-123456789012"
        lines = ["Check: s3", "    [FAIL] severity=high  "]
        vid = _register(
            text="\r\n".join(lines),
            metadata={"quote_rule": WHOLE_LINES, "parameters": {"session_id": sid}},
        )
        _audit(("CTRL-01", vid, "[FAIL] severity=high"), sid=sid)
        body = _get(client, sid, vid).json()
        assert body["text"] == "\r\n".join(lines)
        assert body["citations"][0]["quote_lines"] == [[2, 2]]
        assert _get(client, _audit(("CTRL-01", vid, "x")), vid).status_code == 404

    def test_quote_over_several_lines(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        quote = '"acme-payroll-2026",\n      "Verdict": "PUBLIC"'
        _audit(("CTRL-01", vid, quote), sid=sid)
        body = _get(client, sid, vid).json()
        assert body["citations"][0]["quote_lines"] == [[4, 5]]

    @pytest.mark.parametrize(
        "quote",
        [
            '"Verdict": "PUBLIC",\n',
            '\n      "Verdict": "PUBLIC",',
            '"Verdict": "PUBLIC",',
        ],
    )
    def test_a_line_break_at_an_end_of_the_quote_adds_no_line(self, client, quote):
        vid = _register(metadata=None)
        body = _get(client, _audit(("CTRL-01", vid, quote)), vid).json()
        assert body["citations"][0]["quote_lines"] == [[5, 5]]

    def test_demo_record(self, client):
        sid = str(uuid.uuid4())
        finding = demo_working_papers(session_id=sid).findings[0]
        vid = finding.vault_id_reference
        _audit((finding.control_id, vid, finding.exact_quote_from_evidence), sid=sid)
        body = _get(client, sid, vid).json()
        assert body["verified"] is True
        assert body["citations"][0]["quote_lines"]

    def test_malformed_failed_lines_mark_the_whole_record(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid, metadata={"failed_lines": [[3, 2]]})
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        body = _get(client, sid, vid).json()
        assert body["failed_lines"] == [[1, 10]]
        assert body["citations"][0]["quote_lines"] == []

    def test_encrypted_record(self, client, monkeypatch):
        monkeypatch.setenv("VAULT_ENCRYPTION_KEY", KEY)
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        body = _get(client, sid, vid).json()
        assert body["digest_algorithm"] == "hmac-sha256"
        assert '"Verdict": "PUBLIC"' in body["text"]

        monkeypatch.delenv("VAULT_ENCRYPTION_KEY")
        body = _get(client, sid, vid).json()
        assert body["verified"] is False
        assert "VAULT_ENCRYPTION_KEY is not set" in body["problem"]
        assert body["text"] is None

    @pytest.mark.parametrize(
        "change",
        [
            {"raw_payload": TEXT.replace("PUBLIC", "NOT_PUBLIC")},
            {"raw_payload": ["PUBLIC"]},
            {"raw_payload": None, "encrypted": True},
            {"timestamp": 5, "mcp_source": {"a": "\ud800"}, "sha256": "\u00e9"},
        ],
    )
    def test_changed_record_is_reported_without_its_text(self, client, change):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        _change(vid, **change)
        r = _get(client, sid, vid)
        assert r.status_code == 200
        body = r.json()
        assert body["verified"] is False
        assert body["problem"]
        assert body["text"] is None
        assert body["citations"][0]["quote_lines"] == []
        assert "PUBLIC" not in r.text.replace(json.dumps(QUOTE)[1:-1], "")

    def test_null_state_snapshot_returns_record_without_citations(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        session_manager.save_session(sid, "S3 audit", "ctx", state_snapshot=None)
        remove_flow(sid)
        r = _get(client, sid, vid)
        assert r.status_code == 200
        assert r.json()["citations"] == []

    @pytest.mark.parametrize("content", ["{", "[]", "null", "", "[" * 200_000])
    def test_unreadable_record_is_reported_where_it_is_cited(self, client, content):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(("CTRL-01", vid, QUOTE), sid=sid)
        _path(vid).write_text(content)
        body = _get(client, sid, vid).json()
        assert body["verified"] is False
        assert body["problem"] == "the stored record cannot be read"
        assert body["text"] is None


def _export(client, sid) -> dict[str, bytes]:
    r = client.get(f"/api/sessions/{sid}/export/evidence.zip", headers=AUTH)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/zip"
    assert f'filename="evidence-{sid[:8]}.zip"' in r.headers["content-disposition"]
    archive = zipfile.ZipFile(io.BytesIO(r.content))
    return {name: archive.read(name) for name in archive.namelist()}


class TestEvidenceExport:
    def test_texts_digests_and_quotes(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        older = _register(metadata=None, text="PasswordReusePrevention: 24\r\n")
        _audit(
            ("CTRL-01", vid, QUOTE),
            ("CTRL-02", vid, "a quote that is not in the record"),
            ("CTRL-03", older, "PasswordReusePrevention: 24"),
            ("CTRL-04", "", ""),
            sid=sid,
        )
        files = _export(client, sid)
        assert sorted(files) == sorted(
            [
                "evidence.md",
                f"records/{vid}.txt",
                f"records/{vid}.metadata.json",
                f"records/{older}.txt",
            ]
        )
        assert files[f"records/{vid}.txt"].decode() == TEXT.replace(
            "123456789012", "[REDACTED]"
        )
        assert files[f"records/{older}.txt"] == b"PasswordReusePrevention: 24\r\n"
        index = files["evidence.md"].decode()
        stored = json.loads(_path(vid).read_text())
        for text in (
            stored["sha256"],
            stored["timestamp"],
            "aws.s3.buckets",
            "s3:ListBuckets, sts:GetCallerIdentity",
            "arn:aws:iam::[REDACTED]:user/auditor",
            "partial; lines 6, 9 of the text rest on a failed read",
            "Awaiting human approval at Gate 2",
            "Trail verification at export: legacy_unchained",
            "client data",
            f"Quote cited by CTRL-01, found at line 5 of the text:\n\n    {QUOTE}\n",
            "Quote cited by CTRL-02, NOT VERIFIED",
            "Findings that cite no evidence record: CTRL-04.",
        ):
            assert text in index, text
        assert "123456789012" not in index
        assert "VAULT_ENCRYPTION_KEY" not in index

    @pytest.mark.parametrize("key", [None, KEY])
    def test_the_instructions_in_the_file_give_the_digests(
        self, client, monkeypatch, tmp_path, key
    ):
        if key:
            monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        sid = str(uuid.uuid4())
        vids = [_register(sid), _register(metadata=None)]
        _audit(*[(f"CTRL-0{i}", v, QUOTE) for i, v in enumerate(vids)], sid=sid)
        for name, body in _export(client, sid).items():
            (tmp_path / name).parent.mkdir(exist_ok=True)
            (tmp_path / name).write_bytes(body)
        index = (tmp_path / "evidence.md").read_text()
        assert ("the key is needed" in index) is bool(key)
        script = re.search(r"```python\n(.*?)```", index, re.S)
        assert script
        out = subprocess.run(
            [sys.executable, "-c", script[1]],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        field = "hmac_sha256" if key else "sha256"
        for vid in vids:
            assert f"{vid} {json.loads(_path(vid).read_text())[field]}\n" in out

    def test_a_quote_found_very_often_is_cut_short(self, client):
        quote = '"Verdict": "PUBLIC"'
        vid = _register(metadata=None, text="\n".join([quote] * 60))
        sid = _audit(("CTRL-01", vid, quote))
        index = _export(client, sid)["evidence.md"].decode()
        assert "49, 50 and 10 more of the text:" in index
        lines = _get(client, sid, vid).json()["citations"][0]["quote_lines"]
        assert len(lines) == 60

    @pytest.mark.parametrize("quote", ["", "  "])
    def test_a_record_cited_without_a_quote(self, client, quote):
        vid = _register(metadata=None)
        index = _export(client, _audit(("CTRL-01", vid, quote)))["evidence.md"]
        assert "CTRL-01 cites this record without a quote.\n" in index.decode()
        assert "NOT VERIFIED" not in index.decode()

    def test_missing_and_changed_records_are_listed(self, client):
        sid = str(uuid.uuid4())
        changed, unreadable = _register(sid), _register(sid)
        elsewhere, unknown = _register(str(uuid.uuid4())), str(uuid.uuid4())
        _audit(
            ("CTRL-01", changed, QUOTE),
            ("CTRL-02", unreadable, QUOTE),
            ("CTRL-03", elsewhere, QUOTE),
            ("CTRL-04", unknown, QUOTE),
            ("CTRL-05", "../../etc/passwd", QUOTE),
            sid=sid,
        )
        _change(changed, raw_payload="SECRET CHANGE")
        _path(unreadable).write_text("{")
        files = _export(client, sid)
        assert list(files) == ["evidence.md"]
        index = files["evidence.md"].decode()
        assert "SECRET CHANGE" not in index
        assert "Records that verify: 0 of 5." in index
        assert index.count("**DOES NOT VERIFY**") == 2
        assert index.count("**NOT FOUND**") == 3
        for vid in (changed, unreadable, elsewhere, unknown, "../../etc/passwd"):
            assert f"## Record {vid}\n" in index

    def test_model_text_stays_inert(self, client):
        sid = str(uuid.uuid4())
        vid = _register(sid)
        _audit(
            ("CTRL-01 ![x](http://evil/) | b", vid, "```\n![x](http://evil/) \ud800"),
            sid=sid,
        )
        index = _export(client, sid)["evidence.md"].decode()
        prose = "\n".join(li for li in index.split("\n") if not li.startswith("    "))
        assert "evil" not in prose
        assert "    ```\n    ![x](http://evil/) \ufffd\n" in index

    def test_trail_and_missing_papers_as_in_the_other_exports(self, client):
        sid = _audit(("CTRL-01", "", ""))
        assert (
            "Records that verify: 0 of 0."
            in _export(client, sid)["evidence.md"].decode()
        )
        url = f"/api/sessions/{sid}/export/evidence.zip"
        assert client.get(url).status_code == 401
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
        session_manager.save_session(sid, "S3 audit", "ctx")
        set_flow(sid, flow)
        assert client.get(url, headers=AUTH).status_code == 404

    def test_report_and_oscal_point_to_it(self, client):
        """OSCAL only for a record whose text the file has."""
        sid = str(uuid.uuid4())
        vid, changed = _register(sid), _register(sid)
        elsewhere = _register(str(uuid.uuid4()))
        _change(changed, raw_payload="SECRET CHANGE")
        _completed(
            ("CTRL-01", vid, QUOTE),
            ("CTRL-02", str(uuid.uuid4()), QUOTE),
            ("CTRL-03", changed, QUOTE),
            ("CTRL-04", elsewhere, QUOTE),
            sid=sid,
        )
        base = f"/api/sessions/{sid}/export"
        report = client.get(f"{base}/report.md", headers=AUTH).text
        assert f"`evidence-{sid[:8]}.zip`" in report
        doc = client.get(f"{base}/oscal.json", headers=AUTH).json()
        resources = doc["assessment-results"]["back-matter"]["resources"]
        records = [r for r in resources if "Evidence" in r["title"]]
        assert [r.get("rlinks") for r in records] == [
            [{"href": f"{base}/evidence.zip", "media-type": "application/zip"}],
            None,
            None,
            None,
        ]
        assert ["export has it" in r["description"] for r in records] == [
            True,
            False,
            False,
            False,
        ]


@pytest.mark.parametrize("key", [None, KEY], ids=["sha256", "hmac"])
@pytest.mark.parametrize("metadata", [["a"], "text", 5, True], ids=str)
class TestMetadataThatIsNotAnObject:
    """With a matching digest: the record verifies, but supports no quote."""

    @pytest.fixture
    def vid(self, metadata, key, monkeypatch) -> str:
        if key:
            monkeypatch.setenv("VAULT_ENCRYPTION_KEY", key)
        return _register(metadata=metadata)

    @pytest.mark.parametrize("session_id", [None, "s1"])
    def test_quote_check(self, vid, session_id):
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            vid, QUOTE, session_id=session_id
        )

    def test_endpoint(self, client, vid):
        body = _get(client, _audit(("CTRL-01", vid, QUOTE)), vid).json()
        assert body["verified"] is True
        assert body["failed_lines"] == [[1, 10]]
        assert body["citations"][0]["quote_lines"] == []

    def test_gate_2_names_the_control(self, client, vid):
        sid = _audit(("CTRL-01", vid, QUOTE))
        r = client.patch(
            f"/api/sessions/{sid}/approve",
            json={"gate_number": 2, "human_id": "bob"},
            headers=AUTH,
        )
        assert r.status_code == 409
        assert "quote" in r.json()["detail"]
        assert "CTRL-01" in r.json()["detail"]

    @pytest.mark.parametrize(
        "name",
        ["racm.xlsx", "working-papers.xlsx", "report.md", "oscal.json", "evidence.zip"],
    )
    def test_exports(self, client, vid, name):
        sid = _completed(("CTRL-01", vid, QUOTE))
        r = client.get(f"/api/sessions/{sid}/export/{name}", headers=AUTH)
        assert r.status_code == 200


_ONE_REGION = """=== Region: us-east-1 ===
{
  "Detectors": [
    {
      "DetectorId": "d-1",
      "Status": "ENABLED"
    }
  ],
  "Verdict": "PASS"
}"""


@pytest.mark.parametrize("rule", [None, WHOLE_LINES], ids=["fields", "lines"])
@pytest.mark.parametrize(
    ("regions", "text"),
    [
        (["a", "b"], _ONE_REGION.split("\n", 1)[1]),
        (["a", "b"], _ONE_REGION),
        (["a"], f"{_ONE_REGION}\n{_ONE_REGION}"),
        ([], _ONE_REGION),
        ([1], _ONE_REGION),
        ("a", _ONE_REGION),
        (5, _ONE_REGION),
        (True, _ONE_REGION),
        (None, _ONE_REGION),
    ],
    ids=[
        "no-section",
        "missing-section",
        "extra-section",
        "empty",
        "not-text",
        "text",
        "number",
        "bool",
        "null",
    ],
)
class TestRegionsThatDoNotMatchTheText:
    """With a matching digest: the quote verifies, but supports no pass."""

    @pytest.fixture
    def vid(self, regions, text, rule) -> str:
        metadata = {"collection_status": "complete", "regions": regions}
        if rule:
            metadata["quote_rule"] = rule
        return _register(text=text, metadata=metadata)

    def test_verify_endpoint(self, client, vid):
        body = {"vault_id": vid, "exact_quote": '"Verdict": "PASS"'}
        r = client.post("/api/evidence/verify", json=body, headers=AUTH)
        assert r.status_code == 200
        assert r.json()["verified"] is True
        assert "AWS regions" in r.json()["pass_objection"]

    def test_gate_2_names_the_control(self, client, vid):
        sid = _audit(("CTRL-01", vid, '"Verdict": "PASS"'))
        r = client.patch(
            f"/api/sessions/{sid}/approve",
            json={"gate_number": 2, "human_id": "bob"},
            headers=AUTH,
        )
        assert r.status_code == 409
        assert "CTRL-01: the 'No exception' cites" in r.json()["detail"]

    @pytest.mark.parametrize(
        "name",
        ["racm.xlsx", "working-papers.xlsx", "report.md", "oscal.json", "evidence.zip"],
    )
    def test_exports(self, client, vid, name):
        sid = _completed(("CTRL-01", vid, '"Verdict": "PASS"'))
        r = client.get(f"/api/sessions/{sid}/export/{name}", headers=AUTH)
        assert r.status_code == 200


def test_digest_of_a_record_without_metadata_is_its_files_sha256(client):
    """So `sha256sum records/<id>.txt` is enough for an older record."""
    vid = _register(metadata=None)
    sid = _audit(("CTRL-01", vid, QUOTE))
    text = _export(client, sid)[f"records/{vid}.txt"]
    digest = json.loads(_path(vid).read_text())["sha256"]
    assert hashlib.sha256(text).hexdigest() == digest
