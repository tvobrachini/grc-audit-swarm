"""Tests for PR 6b: per-audit fieldwork tool allowlist and AWS region scoping."""

from __future__ import annotations

import inspect
import io
import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from openpyxl import load_workbook

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    crew_result,
    make_papers,
    make_racm,
    make_report,
)

from api.evidence_export import _record_section
from api.exports import (
    ExportContext,
    _trail_line,
    oscal_json,
    racm_xlsx,
    report_markdown,
    working_papers_xlsx,
)
from api.job_store import get_flow
from api.routers.exports import _load
from api.routers.sessions import _sealed_list
from evals.aws_sim import simulated_account
from swarm import session_manager
from swarm.audit_flow import AuditFlow
from swarm.aws_identity import account_fingerprint
from swarm.crews import fieldwork_crew
from swarm.evidence import (
    EvidenceAssuranceProtocol,
    read_evidence,
    unsupported_passes,
    unverified_findings,
)
from swarm.oscal_ar import PROJECT_NS
from swarm.prompt_inputs import fieldwork_inputs
from swarm.schema import AuditFindingSchema, QA_PushbackSchema
from swarm.state.schema import AuditState
from swarm.tools import aws_checks, aws_tools, findings_tools
from swarm.tools.scope import current_aws_regions

AUTH = {"Authorization": "Bearer test-token"}
TEST_ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"


def _rows_dict(xlsx_bytes: bytes, sheet: str) -> dict[str, str]:
    wb = load_workbook(io.BytesIO(xlsx_bytes))
    ws = wb[sheet]
    return {
        str(r[0]): "" if r[1] is None else str(r[1])
        for r in list(ws.iter_rows(values_only=True))[1:]
    }


def _split_tool_output(result: str) -> tuple[str, str]:
    head, raw = result.split("\nRaw Output: ", 1)
    first_line = head.splitlines()[0]
    if first_line.startswith("Vault ID: "):
        return first_line.removeprefix("Vault ID: "), raw
    marker = "Attempt recorded as "
    return first_line.split(marker, 1)[1].rstrip("."), raw


def _make_regional_client(region: str, *, fail: bool = False):
    client = MagicMock()
    client.meta.region_name = region
    paginator = MagicMock()
    if fail:
        err = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied in region"}},
            "ListDetectors",
        )
        paginator.paginate.side_effect = err
    else:
        paginator.paginate.return_value = [{"DetectorIds": [f"det-{region}"]}]
        client.get_detector.return_value = {"Status": "ENABLED"}
    client.get_paginator.return_value = paginator
    return client


def _make_securityhub_client(region: str, *, fail: bool = False):
    client = MagicMock()
    client.meta.region_name = region
    paginator = MagicMock()
    if fail:
        paginator.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}},
            "GetFindings",
        )
    else:
        paginator.paginate.return_value = [
            {
                "Findings": [
                    {
                        "Id": f"f-{region}-1",
                        "GeneratorId": "cis-1.1",
                        "ProductName": "Security Hub",
                        "Title": f"Check in {region}",
                        "Severity": {"Label": "LOW"},
                        "Region": region,
                        "RecordState": "ACTIVE",
                        "Workflow": {"Status": "NEW"},
                        "Compliance": {"Status": "PASSED"},
                        "Resources": [{"Type": "AwsAccount", "Id": "123456789012"}],
                    }
                ]
            }
        ]
    client.get_paginator.return_value = paginator
    return client


@pytest.fixture
def demo_api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("API_AUTH_TOKEN", "test-token")
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DEMO_STEP_DELAY", "0")
    monkeypatch.setenv("TRAIL_ANCHORS_PATH", str(tmp_path / "anchors.json"))
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.setattr(
        session_manager, "SESSIONS_PATH", str(tmp_path / "sessions.json")
    )
    from api.main import app

    return TestClient(app)


class TestScopeCatalogAndNormalization:
    def test_catalog_matches_all_fieldwork_crew_tools(self, monkeypatch):
        from swarm.tools.scope import AVAILABLE_FIELDWORK_TOOLS

        monkeypatch.setattr(fieldwork_crew, "get_crew_llm", lambda **_: None)
        monkeypatch.setattr(fieldwork_crew, "get_qa_llm", lambda **_: None)
        crew = fieldwork_crew.FieldworkCrew(session_id="s").crew()
        registered = {t.func.__name__ for agent in crew.agents for t in agent.tools}
        catalog_ids = [item["id"] for item in AVAILABLE_FIELDWORK_TOOLS]

        assert len(catalog_ids) == len(set(catalog_ids))
        assert set(catalog_ids) == registered

        by_id = {item["id"]: item for item in AVAILABLE_FIELDWORK_TOOLS}
        for item in AVAILABLE_FIELDWORK_TOOLS:
            assert item["label"]
            assert item["source_type"] in {"aws", "scanner"}
            assert isinstance(item["regional"], bool)

        for global_id in (
            "get_iam_password_policy",
            "list_iam_users_with_mfa",
            "list_public_s3_buckets",
            "get_root_account_summary",
            "get_access_key_age",
            "import_prowler_findings",
        ):
            assert by_id[global_id]["regional"] is False

        for regional_id in (
            "get_cloudtrail_trails",
            "get_kms_key_rotation",
            "get_guardduty_detectors",
            "get_iam_access_analyzer",
            "get_securityhub_findings",
        ):
            assert by_id[regional_id]["regional"] is True

    def test_normalize_selected_tools(self):
        from swarm.tools.scope import normalize_selected_tools

        assert normalize_selected_tools(None) == []
        assert normalize_selected_tools([]) == []
        assert normalize_selected_tools(
            [
                "  get_kms_key_rotation ",
                "list_public_s3_buckets",
                "get_kms_key_rotation",
            ]
        ) == ["get_kms_key_rotation", "list_public_s3_buckets"]

        with pytest.raises(ValueError, match="not a string"):
            normalize_selected_tools("get_kms_key_rotation")
        with pytest.raises(ValueError, match="not a string"):
            normalize_selected_tools(b"get_kms_key_rotation")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="blank"):
            normalize_selected_tools(["   "])
        with pytest.raises(ValueError, match="Unknown"):
            normalize_selected_tools(["delete_everything"])

    def test_normalize_aws_regions(self):
        from swarm.tools.scope import MAX_AWS_REGIONS, normalize_aws_regions

        assert MAX_AWS_REGIONS == 20
        assert normalize_aws_regions(None) == []
        assert normalize_aws_regions([]) == []
        assert normalize_aws_regions(
            [
                " US-EAST-1 ",
                "eu-west-1",
                "us-east-1",
                "us-gov-west-1",
                "cn-north-1",
                "ap-southeast-2",
            ]
        ) == ["us-east-1", "eu-west-1", "us-gov-west-1", "cn-north-1", "ap-southeast-2"]
        assert normalize_aws_regions(["eusc-de-east-1"]) == ["eusc-de-east-1"]

        with pytest.raises(ValueError, match="not a string"):
            normalize_aws_regions("us-east-1")
        with pytest.raises(ValueError, match="not a string"):
            normalize_aws_regions(b"us-east-1")  # type: ignore[arg-type]
        for bad in ("", "   ", "us-east", "east-1", "us-1", "us-east-1;rm", "global"):
            with pytest.raises(ValueError):
                normalize_aws_regions([bad])

        for bad in (
            "us-east-\u0661",  # a digit, but not an ASCII one
            "us-east-1,eu-west-1",
            "us-east-1\neu-west-1",
            "us east-1",
            "us-east-1\x00",
            "abcd-de-east-1",
        ):
            with pytest.raises(ValueError, match="Invalid AWS region"):
                normalize_aws_regions([bad])

        twenty = [f"us-east-{i}" for i in range(1, 21)]
        assert len(normalize_aws_regions(twenty)) == 20
        with pytest.raises(ValueError, match="20"):
            normalize_aws_regions(twenty + ["eu-west-1"])


class TestFieldworkCrewAndRegionContext:
    def test_fieldwork_crew_filters_tools_when_selected(self, monkeypatch):
        monkeypatch.setattr(fieldwork_crew, "get_crew_llm", lambda **_: None)
        monkeypatch.setattr(fieldwork_crew, "get_qa_llm", lambda **_: None)

        default_crew = fieldwork_crew.FieldworkCrew(session_id="s").crew()
        default_tools = {t.func.__name__ for t in default_crew.agents[0].tools}
        assert len(default_tools) == 11

        scoped_crew = fieldwork_crew.FieldworkCrew(
            session_id="s",
            selected_tools=["get_iam_password_policy", "get_guardduty_detectors"],
        ).crew()
        scoped_tools = {t.func.__name__ for t in scoped_crew.agents[0].tools}
        assert scoped_tools == {"get_iam_password_policy", "get_guardduty_detectors"}

    def test_fieldwork_crew_rejects_unknown_tool(self):
        with pytest.raises(ValueError, match="Unknown"):
            fieldwork_crew.FieldworkCrew(session_id="s", selected_tools=["bad_tool"])

    def test_aws_regions_context_multi_region_and_partial_failure(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        clients = {
            "us-east-1": _make_regional_client("us-east-1", fail=False),
            "eu-west-1": _make_regional_client("eu-west-1", fail=True),
        }

        def fake_boto_client(service: str, region_name: str | None = None):
            assert service == "guardduty"
            assert region_name in clients
            return clients[region_name]

        with (
            patch.object(aws_tools, "_boto_client", side_effect=fake_boto_client),
            aws_tools.aws_regions_context(["us-east-1", "eu-west-1"]),
        ):
            assert aws_tools.current_aws_regions() == ("us-east-1", "eu-west-1")
            tool = next(
                t
                for t in aws_tools.make_aws_tools("sess-1")
                if t.func.__name__ == "get_guardduty_detectors"
            )
            output = tool.run("")

        assert aws_tools.current_aws_regions() == ()
        vault_id, raw = _split_tool_output(output)
        assert "=== Region: us-east-1 ===" in raw
        assert "=== Region: eu-west-1 ===" in raw
        assert aws_tools._PARTIAL_NOTICE in output

        record = json.loads((tmp_path / f"{vault_id}.json").read_text())
        assert record["metadata"]["regions"] == ["us-east-1", "eu-west-1"]
        assert record["metadata"]["collection_status"] == "partial"
        assert record["metadata"]["failed_lines"]

        # Healthy region value verifies; failed region error text does not.
        assert EvidenceAssuranceProtocol.verify_exact_quote(
            vault_id, '"DetectorId": "det-us-east-1"', session_id="sess-1"
        )
        assert not EvidenceAssuranceProtocol.verify_exact_quote(
            vault_id, "denied in region", session_id="sess-1"
        )

    def test_aws_regions_context_all_regions_failed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))

        def fake_boto_client(service: str, region_name: str | None = None):
            return _make_regional_client(region_name or "us-east-1", fail=True)

        with (
            patch.object(aws_tools, "_boto_client", side_effect=fake_boto_client),
            aws_tools.aws_regions_context(["us-east-1", "eu-west-1"]),
        ):
            tool = next(
                t
                for t in aws_tools.make_aws_tools("sess-1")
                if t.func.__name__ == "get_guardduty_detectors"
            )
            output = tool.run("")

        assert output.startswith("Collection failed:")
        vault_id, raw = _split_tool_output(output)
        assert "=== Region: us-east-1 ===" in raw
        assert "=== Region: eu-west-1 ===" in raw
        record = json.loads((tmp_path / f"{vault_id}.json").read_text())
        assert record["metadata"]["collection_status"] == "failed"
        assert record["metadata"]["regions"] == ["us-east-1", "eu-west-1"]

    def test_global_tool_ignores_region_context_and_keeps_1arg_boto_client(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        iam = MagicMock()
        iam.get_account_password_policy.return_value = {
            "PasswordPolicy": {"MinimumPasswordLength": 14}
        }
        calls: list[str] = []

        def one_arg_boto_client(service: str):
            calls.append(service)
            return iam

        with (
            patch.object(aws_tools, "_boto_client", side_effect=one_arg_boto_client),
            aws_tools.aws_regions_context(["us-east-1", "eu-west-1"]),
        ):
            tool = next(
                t
                for t in aws_tools.make_aws_tools("sess-1")
                if t.func.__name__ == "get_iam_password_policy"
            )
            output = tool.run("")

        assert calls == ["iam"]
        assert "=== Region:" not in output
        assert '"MinimumPasswordLength": 14' in output

    def test_securityhub_respects_aws_regions_context(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        clients = {
            "us-east-1": _make_securityhub_client("us-east-1", fail=False),
            "ap-southeast-2": _make_securityhub_client("ap-southeast-2", fail=True),
        }

        def fake_boto_client(service: str, region_name: str | None = None):
            assert service == "securityhub"
            return clients[region_name or "us-east-1"]

        with (
            patch.object(findings_tools, "_boto_client", side_effect=fake_boto_client),
            aws_tools.aws_regions_context(["us-east-1", "ap-southeast-2"]),
        ):
            tool = next(
                t
                for t in findings_tools.make_findings_tools("sess-1")
                if t.func.__name__ == "get_securityhub_findings"
            )
            output = tool.run("")

        assert "=== Region: us-east-1 ===" in output
        assert "=== Region: ap-southeast-2 ===" in output
        vault_id, _ = _split_tool_output(output)
        record = json.loads((tmp_path / f"{vault_id}.json").read_text())
        assert record["metadata"]["regions"] == ["us-east-1", "ap-southeast-2"]
        assert record["metadata"]["collection_status"] == "partial"

    def test_aws_checks_signatures_unchanged_for_mcp(self):
        assert list(
            inspect.signature(aws_checks.collect_password_policy).parameters
        ) == ["iam"]
        assert list(inspect.signature(aws_checks.collect_iam_users_mfa).parameters) == [
            "iam"
        ]
        assert list(
            inspect.signature(aws_checks.collect_s3_public_access).parameters
        ) == [
            "s3",
            "s3control",
            "sts",
        ]
        assert list(
            inspect.signature(aws_checks.collect_root_account_summary).parameters
        ) == ["iam"]
        assert list(
            inspect.signature(aws_checks.collect_access_key_age).parameters
        ) == [
            "iam",
            "max_age_days",
            "reference_time",
        ]
        assert list(
            inspect.signature(aws_checks.collect_cloudtrail_trails).parameters
        ) == ["ct_client"]
        assert list(
            inspect.signature(aws_checks.collect_kms_key_rotation).parameters
        ) == ["kms_client"]
        assert list(
            inspect.signature(aws_checks.collect_guardduty_detectors).parameters
        ) == ["gd_client"]
        assert list(
            inspect.signature(aws_checks.collect_iam_access_analyzer).parameters
        ) == ["aa_client"]


def _kms_client(region: str, state: str):
    """A region whose one KMS key rotates (pass) or not (fail), whose key cannot
    be read (denied), or that has no key (empty)."""
    client = MagicMock()
    client.meta.region_name = region
    keys = [] if state == "empty" else [{"KeyId": f"key-{region}"}]
    client.get_paginator.return_value.paginate.return_value = [{"Keys": keys}]
    client.describe_key.return_value = {
        "KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled"}
    }
    client.get_key_rotation_status.return_value = {
        "KeyRotationEnabled": state == "pass"
    }
    if state == "denied":
        client.get_key_rotation_status.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}},
            "GetKeyRotationStatus",
        )
    return client


def _guardduty_client(region: str, status: str):
    client = _make_regional_client(region)
    client.get_detector.return_value = {"Status": status}
    return client


def _read_regions(module, tool_name: str, clients: dict) -> str:
    """Vault ID of what the tool registers when it reads these regions."""
    make = getattr(module, "make_aws_tools", None) or module.make_findings_tools
    with (
        patch.object(
            module,
            "_boto_client",
            side_effect=lambda _, region_name: clients[region_name],
        ),
        aws_tools.aws_regions_context(list(clients)),
    ):
        tool = next(t for t in make("sess-1") if t.func.__name__ == tool_name)
        return _split_tool_output(tool.run(""))[0]


def _payload(vault_id: str) -> str:
    view = read_evidence(vault_id, session_id="sess-1", cited=True)
    assert view and view.text
    return view.text


def _accepts_pass(vault_id: str, quote: str) -> bool:
    finding = AuditFindingSchema(
        control_id="CTRL-01",
        vault_id_reference=vault_id,
        exact_quote_from_evidence=quote,
        tod_conclusion="Effective",
        toe_conclusion="Effective",
        test_conclusion="Tested.",
    )
    assert finding.result == "No exception"
    return not (
        unverified_findings([finding], session_id="sess-1")
        or unsupported_passes([finding], session_id="sess-1")
    )


class TestNoExceptionOverSeveralRegions:
    @pytest.fixture(autouse=True)
    def _vault(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EVIDENCE_VAULT_PATH", str(tmp_path))
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)

    def _kms(self, *states: str) -> str:
        names = ["us-east-1", "eu-west-1", "ap-south-1"]
        clients = {n: _kms_client(n, s) for n, s in zip(names, states, strict=False)}
        return _read_regions(aws_tools, "get_kms_key_rotation", clients)

    @pytest.mark.parametrize(
        "states",
        [
            ("fail", "pass"),
            ("pass", "fail"),
            ("pass", "fail", "pass"),
            ("empty", "empty"),
            ("pass", "denied"),
            ("denied", "pass"),
        ],
    )
    def test_no_quote_supports_a_pass(self, states):
        vault_id = self._kms(*states)
        payload = _payload(vault_id)
        accepted = [
            quote
            for quote in {payload, *payload.split("\n")}
            if _accepts_pass(vault_id, quote)
        ]
        assert accepted == []

    def test_every_region_passes(self):
        vault_id = self._kms("pass", "pass")
        assert _accepts_pass(vault_id, '"Verdict": "PASS"')
        assert _accepts_pass(vault_id, _payload(vault_id))
        assert not _accepts_pass(vault_id, "=== Region: us-east-1 ===")

    @pytest.mark.parametrize("states", [("pass", "empty"), ("empty", "pass")])
    def test_region_with_nothing_to_test_beside_a_pass(self, states):
        vault_id = self._kms(*states)
        assert _accepts_pass(vault_id, '"Verdict": "PASS"')
        assert not _accepts_pass(vault_id, '"Verdict": "UNKNOWN"')
        # From the region that was not tested, and from both.
        assert not _accepts_pass(vault_id, '"evaluated_keys": 0,')
        assert not _accepts_pass(vault_id, '"rotation_disabled": 0,')
        assert not _accepts_pass(vault_id, _payload(vault_id))

    def test_unknown_for_another_reason_beside_a_pass(self):
        # A status the check does not know: read, so the record is complete.
        clients = {
            "us-east-1": _guardduty_client("us-east-1", "ENABLED"),
            "eu-west-1": _guardduty_client("eu-west-1", "SUSPENDED"),
        }
        vault_id = _read_regions(aws_tools, "get_guardduty_detectors", clients)
        assert '"Verdict": "UNKNOWN"' in _payload(vault_id)
        assert not _accepts_pass(vault_id, '"Verdict": "PASS"')

    def test_simulated_account_is_read_per_region(self):
        with (
            simulated_account({"guardduty": True}),
            aws_tools.aws_regions_context(["us-east-1", "eu-west-1"]),
        ):
            tool = next(
                t
                for t in aws_tools.make_aws_tools("sess-1")
                if t.func.__name__ == "get_guardduty_detectors"
            )
            vault_id, _ = _split_tool_output(tool.run(""))
        assert "No enabled GuardDuty detector found in eu-west-1" in _payload(vault_id)
        assert not _accepts_pass(vault_id, '"Verdict": "PASS"')

    @pytest.mark.parametrize("regions", [["us-east-1"], ["us-east-1", "eu-west-1"]])
    def test_healthy_security_hub_record(self, regions):
        clients = {r: _make_securityhub_client(r) for r in regions}
        vault_id = _read_regions(findings_tools, "get_securityhub_findings", clients)
        lines = _payload(vault_id).split("\n")
        finding = next(line for line in lines if "[PASSED]" in line)
        assert _accepts_pass(vault_id, finding)
        header = f"=== Region: {regions[-1]} ==="
        assert header in lines
        for quote in (header, f"  {header}\n", f"{header}\n{lines[1]}"):
            assert not _accepts_pass(vault_id, quote)

    def test_security_hub_record_with_a_failed_region(self):
        clients = {
            "us-east-1": _make_securityhub_client("us-east-1"),
            "eu-west-1": _make_securityhub_client("eu-west-1", fail=True),
        }
        vault_id = _read_regions(findings_tools, "get_securityhub_findings", clients)
        lines = _payload(vault_id).split("\n")
        assert not any(_accepts_pass(vault_id, line) for line in lines if line)

    @pytest.mark.parametrize(
        ("regions", "shown"),
        [
            (["us-east-1"], "us-east-1"),
            (["us-east-1", "eu-west-1"], "us-east-1, eu-west-1"),
        ],
    )
    def test_evidence_views_name_the_regions(self, regions, shown):
        clients = {r: _kms_client(r, "pass") for r in regions}
        vault_id = _read_regions(aws_tools, "get_kms_key_rotation", clients)
        view = read_evidence(vault_id, session_id="sess-1", cited=True)
        assert view and view.region == shown
        assert f"| Region | {shown} |" in _record_section(vault_id, view, [])

    @pytest.mark.parametrize(
        ("module", "tool_name"),
        [
            (aws_tools, "get_kms_key_rotation"),
            (findings_tools, "get_securityhub_findings"),
        ],
    )
    def test_test_double_without_a_region_is_never_bypassed(
        self, module, tool_name, monkeypatch
    ):
        real = MagicMock()
        monkeypatch.setattr("boto3.client", real)
        monkeypatch.setattr(module, "_boto_client", lambda service: MagicMock())
        make = getattr(module, "make_aws_tools", None) or module.make_findings_tools
        tool = next(t for t in make("sess-1") if t.func.__name__ == tool_name)
        with aws_tools.aws_regions_context(["us-east-1"]):
            with pytest.raises(TypeError, match="region_name"):
                tool.func("")
        real.assert_not_called()


class TestFlowTrailAndPromptInputs:
    def test_state_and_authoritative_trail_resist_tampering(self):
        state = AuditState()
        assert state.selected_tools == []
        assert state.aws_regions == []

        flow = AuditFlow()
        flow.record_preparer(
            "Pat",
            selected_tools=["get_guardduty_detectors", "get_kms_key_rotation"],
            aws_regions=["US-EAST-1", "eu-west-1"],
        )
        entry = flow.state.approval_trail[0]
        assert entry["selected_tools"] == "get_guardduty_detectors,get_kms_key_rotation"
        assert entry["aws_regions"] == "us-east-1,eu-west-1"

        # Tampering with mutable state cannot override the sealed trail.
        flow.state.selected_tools = ["list_public_s3_buckets"]
        flow.state.aws_regions = ["ap-south-1"]
        assert flow.selected_tools() == [
            "get_guardduty_detectors",
            "get_kms_key_rotation",
        ]
        assert flow.aws_regions() == ["us-east-1", "eu-west-1"]

        # Blank creation also seals empty keys so later state tampering cannot invent them.
        blank = AuditFlow()
        blank.record_preparer("Pat")
        assert blank.state.approval_trail[0]["selected_tools"] == ""
        assert blank.state.approval_trail[0]["aws_regions"] == ""
        blank.state.selected_tools = ["get_kms_key_rotation"]
        blank.state.aws_regions = ["us-west-2"]
        assert blank.selected_tools() == []
        assert blank.aws_regions() == []

        # An audit_created entry without those keys is from before the scope
        # existed, so values in the editable state were never sealed.
        legacy = AuditFlow()
        legacy.record_preparer("Pat")
        legacy.state.approval_trail[0].pop("selected_tools", None)
        legacy.state.approval_trail[0].pop("aws_regions", None)
        legacy.state.selected_tools = ["get_kms_key_rotation"]
        legacy.state.aws_regions = ["us-west-2"]
        assert legacy.selected_tools() == []
        assert legacy.aws_regions() == []
        stored = {"state_snapshot": legacy.state.model_dump(mode="json")}
        assert stored["state_snapshot"]["aws_regions"] == ["us-west-2"]
        assert _sealed_list(stored, None, "selected_tools") == []
        assert _sealed_list(stored, None, "aws_regions") == []

    def test_fieldwork_phase_uses_selected_tools_and_regions_context(self, monkeypatch):
        monkeypatch.delenv("DEMO_MODE", raising=False)
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        flow = AuditFlow()
        flow.state.theme = "CloudTrail review"
        flow.state.racm_plan = make_racm()
        flow.record_preparer(
            "Pat",
            selected_tools=["get_cloudtrail_trails"],
            aws_regions=["us-east-1", "eu-west-1"],
        )
        flow.begin_phase_1()
        flow.state.racm_plan = make_racm()
        flow.machine.complete_phase_1()
        flow._commit_status()
        flow.begin_phase_2("Alice")

        seen: dict[str, object] = {}

        class _FakeCrew:
            def kickoff(self, inputs):
                from swarm.crews._compat import NativeCrewOutput, NativeTaskOutput

                seen["regions"] = aws_tools.current_aws_regions()
                seen["inputs"] = inputs
                return NativeCrewOutput(
                    tasks_output=[
                        NativeTaskOutput(
                            name="execution_evaluation_task", pydantic=make_papers()
                        ),
                        NativeTaskOutput(
                            name="eval_qa_gate_task",
                            pydantic=QA_PushbackSchema(approved=True),
                        ),
                    ]
                )

        def fake_crew_cls(
            session_id, event_callback=None, skill_context=None, selected_tools=()
        ):
            seen["selected_tools"] = list(selected_tools)
            obj = MagicMock()
            obj.crew.return_value = _FakeCrew()
            return obj

        with (
            patch("swarm.audit_flow.FieldworkCrew", side_effect=fake_crew_cls),
            patch.object(flow, "_evidence_rejection", return_value=None),
            patch.object(flow, "_completeness_violations", return_value=[]),
            patch.object(
                flow,
                "lint_phase_artifact",
                return_value=MagicMock(ran=False, errors=[]),
            ),
        ):
            flow.generate_fieldwork()

        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert seen["selected_tools"] == ["get_cloudtrail_trails"]
        assert seen["regions"] == ("us-east-1", "eu-west-1")
        assert aws_tools.current_aws_regions() == ()
        inputs = seen["inputs"]
        assert isinstance(inputs, dict)
        assert "get_cloudtrail_trails" in inputs["test_plan"]
        assert "us-east-1, eu-west-1" in inputs["test_plan"]

    def test_fieldwork_inputs_unchanged_when_unscoped(self):
        racm = make_racm()
        unscoped = fieldwork_inputs("IAM", racm)
        assert "Scope constraints:" not in unscoped["test_plan"]
        assert set(unscoped) == {"theme", "test_plan", "qa_feedback"}
        scoped = fieldwork_inputs(
            "IAM",
            racm,
            selected_tools=["get_kms_key_rotation"],
            aws_regions=["us-east-1"],
        )
        assert "Allowed fieldwork tools: get_kms_key_rotation." in scoped["test_plan"]
        assert "Scoped AWS regions: us-east-1." in scoped["test_plan"]
        assert set(scoped) == {"theme", "test_plan", "qa_feedback"}


class TestAccountAndScopeTogether:
    """Account binding (#315) and the per-audit scope on one audit."""

    TOOLS = ["get_kms_key_rotation", "get_guardduty_detectors"]
    REGIONS = ["us-east-1", "eu-west-1"]

    def _create(self, client, path) -> str:
        fields = {
            "theme": "KMS",
            "business_context": "ctx",
            "prepared_by": "Pat",
            "audit_period": "FY2026",
            "expected_account_id": TEST_ACCOUNT,
            "selected_tools": self.TOOLS,
            "aws_regions": self.REGIONS,
        }
        body = {"json": fields}
        if path:
            document = ("scope.txt", b"KMS scope", "text/plain")
            body = {"data": fields, "files": {"document": document}}
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            created = client.post(f"/api/sessions{path}", headers=AUTH, **body)
        assert created.status_code == 201, created.text
        return created.json()["session_id"]

    def _run_fieldwork(self, flow, account):
        """Run Phase 2 with STS answering ``account``: what each step saw, in order."""
        seen: list[tuple] = []

        def sts_client(service, **kwargs):
            seen.append((service, kwargs.get("region_name")))
            seen.append(("regions at the account check", current_aws_regions()))
            sts = MagicMock()
            sts.get_caller_identity.return_value = {"Account": account}
            return sts

        def crew_cls(session_id, *, selected_tools, **_):
            def kickoff(inputs):
                seen.append(("regions at fieldwork", current_aws_regions()))
                seen.append(("plan", inputs["test_plan"]))
                return crew_result(2, APPROVED, make_papers())

            seen.append(("tools", selected_tools))
            crew = MagicMock(kickoff=kickoff)
            return MagicMock(crew=MagicMock(return_value=crew))

        with (
            patch("swarm.audit_flow.collected_evidence_source", return_value="client"),
            patch("swarm.aws_identity.boto3.client", side_effect=sts_client),
            patch("swarm.audit_flow.FieldworkCrew", side_effect=crew_cls),
            patch.object(flow, "_evidence_rejection", return_value=None),
            patch.object(flow, "_completeness_violations", return_value=[]),
        ):
            flow.generate_fieldwork()
        return seen

    @pytest.mark.parametrize("path", ["", "/with-document"])
    @pytest.mark.parametrize("account", [TEST_ACCOUNT, OTHER_ACCOUNT])
    def test_sealed_entry_run_and_report(
        self, demo_api_client, monkeypatch, path, account
    ):
        monkeypatch.setenv("DEMO_MODE", "0")
        monkeypatch.setenv("ALLOW_CLIENT_EVIDENCE_TO_LLM", "1")
        monkeypatch.delenv("VAULT_ENCRYPTION_KEY", raising=False)
        monkeypatch.delenv("PROWLER_FINDINGS_PATH", raising=False)
        sid = self._create(demo_api_client, path)
        expected = account_fingerprint(TEST_ACCOUNT)

        flow = get_flow(sid)
        assert flow is not None
        entry = flow.state.approval_trail[0]
        assert entry["action"] == "audit_created"
        assert entry["expected_account_fingerprint"] == expected
        assert entry["selected_tools"] == ",".join(self.TOOLS)
        assert entry["aws_regions"] == ",".join(self.REGIONS)
        assert entry["audit_period"] == "FY2026"
        # Edited state changes none of them.
        flow.state.expected_account_fingerprint = ""
        flow.state.selected_tools = flow.state.aws_regions = []
        detail = demo_api_client.get(f"/api/sessions/{sid}", headers=AUTH).json()
        assert detail["expected_account_fingerprint"] == expected
        assert detail["selected_tools"] == self.TOOLS
        assert detail["aws_regions"] == self.REGIONS

        flow.state.racm_plan = make_racm()
        flow.machine.complete_phase_1()
        flow._commit_status()
        flow.begin_phase_2("Alice")
        seen = self._run_fieldwork(flow, account)
        # The account check comes first, with a client the scope does not change.
        assert seen[:2] == [("sts", None), ("regions at the account check", ())]
        if account == OTHER_ACCOUNT:
            assert len(seen) == 2
            assert flow.state.status == "ERROR_PHASE_2"
            return
        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert seen[2:4] == [
            ("tools", self.TOOLS),
            ("regions at fieldwork", tuple(self.REGIONS)),
        ]
        assert "Scoped AWS regions: us-east-1, eu-west-1." in seen[4][1]

        ctx = _load(sid)[1]
        lines = report_markdown(make_report(), flow.state.approval_trail, ctx)
        start = lines.split("\n").index("> Audit period: FY2026.")
        assert lines.split("\n")[start + 1 : start + 5] == [
            f"> Expected AWS account fingerprint: {expected}.",
            f"> Observed AWS account fingerprint: {expected}.",
            "> Selected tools: get_kms_key_rotation, get_guardduty_detectors.",
            "> AWS regions: us-east-1, eu-west-1.",
        ]
        assert TEST_ACCOUNT not in lines

    @pytest.mark.parametrize("path", ["", "/with-document"])
    @pytest.mark.parametrize("field", ["selected_tools", "aws_regions"])
    def test_refused_scope_does_not_repeat_what_was_sent(
        self, demo_api_client, path, field
    ):
        """An account ID typed in the wrong field, as for the account fields."""
        hyphened = f"{TEST_ACCOUNT[:4]}-{TEST_ACCOUNT[4:8]}-{TEST_ACCOUNT[8:]}"
        for value in (TEST_ACCOUNT, hyphened):
            fields = {"theme": "T", "business_context": "C", field: [value]}
            fields["prepared_by"] = "Pat"
            body = {"json": fields}
            if path:
                document = ("scope.txt", b"scope", "text/plain")
                body = {"data": fields, "files": {"document": document}}
            r = demo_api_client.post(f"/api/sessions{path}", headers=AUTH, **body)
            assert r.status_code == 422
            assert value not in r.text
            assert "Unknown fieldwork tool" in r.text or "Invalid AWS region" in r.text


class TestAPIAndExports:
    def test_config_exposes_available_tools(self, demo_api_client):
        from swarm.tools.scope import available_fieldwork_tools

        r = demo_api_client.get("/api/config", headers=AUTH)
        assert r.status_code == 200
        assert r.json()["available_tools"] == available_fieldwork_tools()

    def test_api_json_and_multipart_create_and_validation(self, demo_api_client):
        with patch("api.routers.sessions.get_executor", return_value=MagicMock()):
            bad_tool = demo_api_client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM",
                    "business_context": "ctx",
                    "prepared_by": "Pat",
                    "selected_tools": ["not_a_real_tool"],
                },
            )
            assert bad_tool.status_code == 422

            bad_region = demo_api_client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM",
                    "business_context": "ctx",
                    "prepared_by": "Pat",
                    "aws_regions": ["mars-west-99x"],
                },
            )
            assert bad_region.status_code == 422

            bare_str = demo_api_client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM",
                    "business_context": "ctx",
                    "prepared_by": "Pat",
                    "selected_tools": "get_iam_password_policy",
                },
            )
            assert bare_str.status_code == 422

            created = demo_api_client.post(
                "/api/sessions",
                headers=AUTH,
                json={
                    "theme": "IAM",
                    "business_context": "ctx",
                    "prepared_by": "Pat",
                    "selected_tools": [
                        "get_iam_password_policy",
                        "get_kms_key_rotation",
                    ],
                    "aws_regions": ["EU-WEST-1", "us-east-1"],
                },
            )
            assert created.status_code == 201, created.text
            sid = created.json()["session_id"]
            detail = demo_api_client.get(f"/api/sessions/{sid}", headers=AUTH).json()
            assert detail["selected_tools"] == [
                "get_iam_password_policy",
                "get_kms_key_rotation",
            ]
            assert detail["aws_regions"] == ["eu-west-1", "us-east-1"]

            doc = demo_api_client.post(
                "/api/sessions/with-document",
                headers=AUTH,
                data={
                    "theme": "KMS",
                    "prepared_by": "Pat",
                    "selected_tools": [
                        "get_kms_key_rotation",
                        "get_guardduty_detectors",
                    ],
                    "aws_regions": ["ap-southeast-2", "us-east-1"],
                },
                files={"document": ("scope.txt", b"KMS scope", "text/plain")},
            )
            assert doc.status_code == 201, doc.text
            doc_sid = doc.json()["session_id"]
            doc_detail = demo_api_client.get(
                f"/api/sessions/{doc_sid}", headers=AUTH
            ).json()
            assert doc_detail["selected_tools"] == [
                "get_kms_key_rotation",
                "get_guardduty_detectors",
            ]
            assert doc_detail["aws_regions"] == ["ap-southeast-2", "us-east-1"]

    def test_exports_include_selected_tools_and_aws_regions(self):
        racm = make_racm()
        papers = make_papers()
        report = make_report()
        ctx_scoped = ExportContext(
            "s-1",
            "Scoped Audit",
            "COMPLETED",
            frozenset({1, 2, 3}),
            selected_tools=("get_kms_key_rotation", "get_guardduty_detectors"),
            aws_regions=("us-east-1", "eu-west-1"),
        )
        ctx_default = ExportContext(
            "s-2",
            "Default Audit",
            "COMPLETED",
            frozenset({1, 2, 3}),
        )

        scoped_info = _rows_dict(racm_xlsx(racm, ctx_scoped), "Export Info")
        assert (
            scoped_info["Selected tools"]
            == "get_kms_key_rotation, get_guardduty_detectors"
        )
        assert scoped_info["AWS regions"] == "us-east-1, eu-west-1"

        default_info = _rows_dict(racm_xlsx(racm, ctx_default), "Export Info")
        assert default_info["Selected tools"] == "Default (all)"
        assert default_info["AWS regions"] == "Default (environment)"

        wp_info = _rows_dict(working_papers_xlsx(papers, ctx_scoped), "Export Info")
        assert (
            wp_info["Selected tools"] == "get_kms_key_rotation, get_guardduty_detectors"
        )
        assert wp_info["AWS regions"] == "us-east-1, eu-west-1"

        trail = [
            {
                "gate": "Audit created",
                "human": "Pat",
                "timestamp": "2026-01-01T00:00:00+00:00",
                "action": "audit_created",
                "selected_tools": "get_kms_key_rotation,get_guardduty_detectors",
                "aws_regions": "us-east-1,eu-west-1",
            }
        ]
        line = _trail_line(trail[0])
        assert "selected tools: get_kms_key_rotation,get_guardduty_detectors" in line
        assert "AWS regions: us-east-1,eu-west-1" in line

        md_scoped = report_markdown(report, trail, ctx_scoped)
        assert (
            "> Selected tools: get_kms_key_rotation, get_guardduty_detectors."
            in md_scoped
        )
        assert "> AWS regions: us-east-1, eu-west-1." in md_scoped

        md_default = report_markdown(report, [], ctx_default)
        assert "> Selected tools: Default (all)." in md_default
        assert "> AWS regions: Default (environment)." in md_default

        oscal_scoped = json.loads(oscal_json(report, papers, racm, trail, ctx_scoped))
        props_scoped = {
            p["name"]: p["value"]
            for p in oscal_scoped["assessment-results"]["metadata"]["props"]
            if p.get("ns") == PROJECT_NS
        }
        assert (
            props_scoped["selected-tools"]
            == "get_kms_key_rotation, get_guardduty_detectors"
        )
        assert props_scoped["aws-regions"] == "us-east-1, eu-west-1"

        oscal_default = json.loads(oscal_json(report, papers, racm, [], ctx_default))
        props_default = {
            p["name"]: p["value"]
            for p in oscal_default["assessment-results"]["metadata"]["props"]
            if p.get("ns") == PROJECT_NS
        }
        assert props_default["selected-tools"] == "Default (all)"
        assert props_default["aws-regions"] == "Default (environment)"
