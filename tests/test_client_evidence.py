"""Client evidence goes to a model only with ALLOW_CLIENT_EVIDENCE_TO_LLM (ADR-014).

Models and the AWS emulator are stub servers on localhost. Whether something was sent
is read from the requests they received.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import uuid
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from flow_builders import (  # type: ignore[import-not-found]
    APPROVED,
    approve_earlier_gates,
    crew_result,
    make_flow,
    make_papers,
    make_racm,
    make_verified_papers,
    run_phase,
)

from api.job_store import get_flow, remove_flow, set_flow
from api.models import GenerationRunSummary
from api.routers import sessions
from evals import run as eval_run
from evals.answer_key import load_answer_key, select_scenarios
from evals.pipeline import ReplayCrews, run_scenario
from evals.qa_seeding import run_qa_seeding
from swarm import client_evidence, session_manager
from swarm.audit_flow import AuditFlow
from swarm.client_evidence import (
    ClientEvidenceRefusedError,
    EvidenceSource,
    client_evidence_allowed,
    collected_evidence_source,
    prompts_hold,
)
from swarm.decision_engine import JevDecisionEngine
from swarm.llm_gateway import ZeroFrameworkLLMGateway
from swarm.model_routing import EffortLevel, ModelFamily, ModelSpec
from swarm.provenance import start_generation_run
from swarm.schema import QA_PushbackSchema
from swarm.state.repository import FlowRepository
from swarm.tools import aws_tools, findings_tools

SETTING = "ALLOW_CLIENT_EVIDENCE_TO_LLM"
REAL_LOOKING_ACCOUNT = "314159265358"


def _not_tested_papers() -> str:
    papers = make_papers()
    finding = papers.findings[0].model_dump(mode="json")
    finding.update(
        vault_id_reference="",
        exact_quote_from_evidence="",
        tod_conclusion="Not tested",
        toe_conclusion="Not tested",
        toe_basis=None,
        result="Not tested",
    )
    return json.dumps({"theme": papers.theme, "findings": [finding]})


def _reply(system: str) -> str:
    """A valid reply for the JSON schema named in the system prompt."""
    replies = {
        "RiskControlMatrixSchema": lambda: make_racm().model_dump_json(),
        "WorkingPaperSchema": _not_tested_papers,
        "QA_PushbackSchema": lambda: '{"approved": true}',
        "DeficiencyEvaluationSetSchema": lambda: json.dumps(
            {"deficiency_scale": "Risk rating", "evaluations": []}
        ),
        "OSCAL_SAR_Schema": lambda: json.dumps(
            {
                "metadata": {
                    "title": "S3",
                    "last_modified": "2026-12-25",
                    "version": "1",
                },
                "import_ap": {"href": "RACM"},
                "results": [],
            }
        ),
        "_TextEnvelope": lambda: '{"content": "Stub text."}',
    }
    title = json.loads(system.rsplit("JSON Schema:\n", 1)[1])["title"]
    return replies[title]()


@pytest.fixture
def model_server(monkeypatch):
    """A server on localhost that answers both API formats and keeps each request."""
    seen: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, body))
            if self.path == "/v1/messages":
                text = _reply(body["system"])
                out = {
                    "content": [{"type": "text", "text": text}],
                    "stop_reason": "end_turn",
                }
            else:
                text = _reply(body["messages"][0]["content"])
                out = {"choices": [{"message": {"content": text}}]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for var in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(var, "127.0.0.1,localhost,moto")
    yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_port}", seen=seen)
    server.shutdown()
    server.server_close()


@pytest.fixture
def clean_env(monkeypatch):
    """Fake AWS credentials and no model, endpoint or scanner setting."""
    for var in list(os.environ):
        if var.endswith(("_API_KEY", "_MODEL", "_BASE_URL")) or var.startswith("AWS_"):
            monkeypatch.delenv(var)
    for var in ("PROWLER_FINDINGS_PATH", "DEMO_MODE", "CI", "GITHUB_ACTIONS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    return monkeypatch


@pytest.fixture
def env(clean_env):
    """moto answers for AWS itself, so no test can reach it. It does not touch the
    localhost stubs. The harness tests start their own, which must be the only one."""
    with mock_aws():
        yield clean_env


@pytest.fixture
def local_models(env, model_server):
    """Drafter and reviewer behind one localhost server, without any API key."""
    env.setenv("OLLAMA_MODEL", "claude-opus-5-6")
    env.setenv("OLLAMA_BASE_URL", model_server.url)
    env.setenv("QA_LLM_MODEL", "anthropic/claude-sonnet-5-6")
    env.setenv("QA_LLM_BASE_URL", model_server.url)
    return model_server


@pytest.fixture
def sts_server(model_server):
    """Start an AWS endpoint on localhost that only answers GetCallerIdentity."""
    servers = []

    def start(account: str, reply: str | None = None) -> SimpleNamespace:
        calls: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                calls.append(self.rfile.read(length).decode())
                identity = (
                    '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/'
                    '2011-06-15/"><GetCallerIdentityResult><Account>'
                    f"{account}</Account></GetCallerIdentityResult>"
                    "</GetCallerIdentityResponse>"
                )
                data = (identity if reply is None else reply).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_PUT = do_POST

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return SimpleNamespace(port=server.server_port, calls=calls)

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def aws_reads(monkeypatch):
    """The services the Fieldwork tools create a client for."""
    services: list[str] = []

    def client(service: str):
        services.append(service)
        return boto3.client(service)

    monkeypatch.setattr(aws_tools, "_boto_client", client)
    monkeypatch.setattr(findings_tools, "_boto_client", client)
    return services


def _ask_model(url: str) -> QA_PushbackSchema:
    return ZeroFrameworkLLMGateway().invoke_structured(
        phase=0,
        role="qa",
        spec=ModelSpec("ollama/qwen3", ModelFamily.OTHER, EffortLevel.LOW),
        system_prompt="Sys",
        user_prompt="alice-admin has no MFA",
        response_model=QA_PushbackSchema,
        base_url=url,
    )


# ── The gateway, where requests leave ────────────────────────────────────────


class TestGateway:
    @pytest.mark.parametrize("source", ["client", "unknown", "", "something-new"])
    def test_no_request_leaves_when_refused(self, model_server, source):
        with prompts_hold(source):
            with pytest.raises(ClientEvidenceRefusedError, match=SETTING):
                _ask_model(model_server.url)
        assert model_server.seen == []

    def test_a_call_nobody_described_is_refused(self, model_server):
        # A new thread has no declaration, like a new call path that forgot it.
        errors = []

        def call():
            try:
                _ask_model(model_server.url)
            except ClientEvidenceRefusedError as exc:
                errors.append(exc)

        thread = threading.Thread(target=call)
        thread.start()
        thread.join()
        assert len(errors) == 1
        assert model_server.seen == []

    @pytest.mark.parametrize("source", ["none", "demo", "simulated"])
    def test_other_evidence_needs_no_setting(self, model_server, source):
        with prompts_hold(source):
            assert _ask_model(model_server.url).approved is True
        assert len(model_server.seen) == 1

    def test_setting_allows_client_evidence(self, monkeypatch, model_server):
        monkeypatch.setenv(SETTING, "1")
        with prompts_hold("client"):
            assert _ask_model(model_server.url).approved is True
        assert len(model_server.seen) == 1

    @pytest.mark.parametrize(
        "value, allowed",
        [("1", True), (" True ", True), ("yes", True), ("on", True)]
        + [(v, False) for v in ("", "0", "false", "no", "maybe", "gemini")],
    )
    def test_only_an_explicit_yes_allows(self, monkeypatch, value, allowed):
        monkeypatch.setenv(SETTING, value)
        assert client_evidence_allowed() is allowed

    def test_decision_engine_sends_nothing_when_refused(self, monkeypatch):
        sdk = MagicMock()
        monkeypatch.setitem(sys.modules, "typesafe", sdk)
        engine = JevDecisionEngine(api_key="x")
        with prompts_hold("client"):
            assert engine.noul("alice-admin").backend == "typesafe-jev-fallback"
            chosen = engine.choice("alice-admin", ["a", "b"])
        assert chosen.backend == "typesafe-jev-fallback"
        sdk.Client.assert_not_called()


# ── Real or simulated AWS ────────────────────────────────────────────────────


class TestCollectedEvidenceSource:
    def test_default_endpoints_are_a_real_account(self, env):
        assert collected_evidence_source() == EvidenceSource.CLIENT

    @pytest.mark.parametrize("account", ["123456789012", "000000000000"])
    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "moto"])
    def test_emulator_is_simulated(self, env, sts_server, host, account):
        emulator = sts_server(account)
        resolve = socket.getaddrinfo
        env.setattr(
            socket,
            "getaddrinfo",
            lambda name, *a, **kw: resolve(
                "127.0.0.1" if name == "moto" else name, *a, **kw
            ),
        )
        env.setenv("AWS_ENDPOINT_URL", f"http://{host}:{emulator.port}")
        assert collected_evidence_source() == EvidenceSource.SIMULATED
        assert len(emulator.calls) == 1

    def test_local_proxy_to_a_real_account_is_client(self, env, sts_server):
        proxy = sts_server(REAL_LOOKING_ACCOUNT)
        env.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{proxy.port}")
        assert collected_evidence_source() == EvidenceSource.CLIENT

    @pytest.mark.parametrize("service", client_evidence.AWS_SERVICES)
    def test_one_service_elsewhere_is_client(self, env, sts_server, service):
        emulator = sts_server("123456789012")
        env.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{emulator.port}")
        variable = {"accessanalyzer": "ACCESSANALYZER", "s3control": "S3_CONTROL"}
        env.setenv(
            f"AWS_ENDPOINT_URL_{variable.get(service, service.upper())}",
            "https://aws.example.com",
        )
        assert collected_evidence_source() == EvidenceSource.CLIENT
        assert emulator.calls == []

    def test_ignored_endpoint_setting_is_client(self, env, sts_server):
        emulator = sts_server("123456789012")
        env.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{emulator.port}")
        env.setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
        assert collected_evidence_source() == EvidenceSource.CLIENT

    @pytest.mark.parametrize(
        "url", ["https://vpce-1.iam.us-east-1.vpce.amazonaws.com", "http://10.0.0.5"]
    )
    def test_endpoint_that_is_not_local_is_not_asked(self, env, url):
        env.setenv("AWS_ENDPOINT_URL", url)
        env.setattr(
            "botocore.httpsession.URLLib3Session.send",
            lambda *a: pytest.fail("contacted"),
        )
        assert collected_evidence_source() == EvidenceSource.CLIENT

    @pytest.mark.parametrize(
        "host",
        [
            "167772165",
            "0x0a000005",
            "0",
            "10.5",
            "[::ffff:10.0.0.5]",
            "１６７７７２１６５",
        ],
    )
    def test_numeric_host_is_an_address_and_not_a_name(self, env, host):
        env.setenv("AWS_ENDPOINT_URL", f"http://{host}:5000")
        env.setattr(
            "botocore.httpsession.URLLib3Session.send",
            lambda *a: pytest.fail("contacted"),
        )
        assert collected_evidence_source() not in client_evidence._NOT_CLIENT_DATA

    @pytest.mark.parametrize("host", ["2130706433", "0x7f000001", "127.1", "::1"])
    def test_numeric_loopback_is_local(self, host):
        assert client_evidence._is_emulator_host(host) is True

    @pytest.mark.parametrize(
        "reply",
        [
            "<not-xml",
            '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"/>',
        ],
    )
    def test_unusable_identity_reply_is_unknown(self, env, sts_server, reply):
        broken = sts_server("", reply=reply)
        env.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{broken.port}")
        assert collected_evidence_source() == EvidenceSource.UNKNOWN
        assert broken.calls

    def test_unexpected_error_is_unknown(self, env):
        env.setattr(boto3, "client", MagicMock(side_effect=KeyError("Account")))
        assert collected_evidence_source() == EvidenceSource.UNKNOWN

    def test_emulator_that_does_not_answer_is_unknown(self, env):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        for var in ("NO_PROXY", "no_proxy"):
            env.setenv(var, "127.0.0.1")
        env.setenv("AWS_ENDPOINT_URL", f"http://127.0.0.1:{port}")
        assert collected_evidence_source() == EvidenceSource.UNKNOWN

    def test_missing_region_is_not_simulated(self, env):
        env.delenv("AWS_DEFAULT_REGION")
        assert collected_evidence_source() not in client_evidence._NOT_CLIENT_DATA

    def test_scanner_file_is_client_even_with_simulated_aws(self, env, tmp_path):
        env.setenv("PROWLER_FINDINGS_PATH", str(tmp_path / "prowler.json"))
        with prompts_hold(EvidenceSource.SIMULATED):
            assert collected_evidence_source() == EvidenceSource.CLIENT

    def test_every_service_the_tools_read_is_checked(self, env, aws_reads):
        with mock_aws():
            for tool in [
                *aws_tools.make_aws_tools(None),
                *findings_tools.make_findings_tools("s"),
            ]:
                tool.run("")
        assert set(aws_reads) == set(client_evidence.AWS_SERVICES)


# ── A whole phase ────────────────────────────────────────────────────────────


class TestFieldwork:
    def test_real_account_is_refused_before_aws_is_read(self, local_models, aws_reads):
        flow = make_flow(2)
        with mock_aws():  # a gap in the check must not reach AWS from a test
            flow.generate_fieldwork()

        assert flow.state.status == "ERROR_PHASE_2"
        assert f"{SETTING}=1" in flow.state.current_human_dossier
        assert "real AWS account" in flow.state.current_human_dossier
        assert aws_reads == []
        assert local_models.seen == []
        run = flow.state.generation_runs[-1]
        assert (run.outcome, run.evidence_source) == ("error", "client")
        assert run.client_evidence_allowed is False
        # Nothing was collected, so a retry against the emulator is possible.
        assert flow.state.evidence_source == "none"
        flow.retry_phase(2, "Ivan In-Charge")
        with mock_aws(), prompts_hold("simulated"):
            flow.generate_fieldwork()
        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert flow.state.evidence_source == "simulated"

    def test_scanner_file_is_refused_before_it_is_read(
        self, env, local_models, sts_server, tmp_path
    ):
        env.setenv(
            "AWS_ENDPOINT_URL", f"http://127.0.0.1:{sts_server('123456789012').port}"
        )
        env.setenv("PROWLER_FINDINGS_PATH", str(tmp_path / "client.json"))
        flow = make_flow(2)
        flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert SETTING in flow.state.current_human_dossier
        assert local_models.seen == []

    def test_setting_allows_a_real_account_and_is_recorded(
        self, env, local_models, aws_reads
    ):
        env.setenv(SETTING, "1")
        flow = make_flow(2)
        with mock_aws():
            flow.generate_fieldwork()

        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert {path for path, _ in local_models.seen} == {
            "/v1/chat/completions",
            "/v1/messages",
        }
        assert "iam" in aws_reads
        assert flow.state.evidence_source == "client"
        run = flow.state.generation_runs[-1]
        assert (run.evidence_source, run.client_evidence_allowed) == ("client", True)
        assert GenerationRunSummary(**run.model_dump()).evidence_source == "client"

        flow.return_for_rework(2, "Rita Reviewer", "Quote the policy.")
        entry = flow.state.approval_trail[-1]
        assert entry["generation_model"] == "ollama/claude-opus-5-6"
        assert entry["generation_qa_model"] == "anthropic/claude-sonnet-5-6"
        assert entry["generation_evidence_source"] == "client"
        assert entry["generation_client_evidence_allowed"] == "true"
        assert flow.verify_trail()["ok"] is True

    def test_crew_that_fails_halfway_leaves_the_audit_marked(
        self, env, local_models, aws_reads
    ):
        env.setenv(SETTING, "1")
        env.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:1")  # refuses connections
        env.setattr("swarm.llm_gateway.time.sleep", lambda s: None)
        flow = make_flow(2)
        with mock_aws():
            flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert "iam" in aws_reads
        assert flow.state.evidence_source == "client"

    def test_error_while_finding_the_source_ends_the_phase(self, env):
        env.setattr(
            "swarm.audit_flow.collected_evidence_source",
            MagicMock(side_effect=OSError("boom")),
        )
        flow = make_flow(2)
        flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert flow.state.generation_runs[-1].outcome == "error"

    @pytest.mark.parametrize("setting", ["", "1"])
    def test_source_that_changes_before_the_second_attempt_is_refused(
        self, env, setting
    ):
        env.setenv(SETTING, setting)
        env.setattr(
            "swarm.audit_flow.collected_evidence_source",
            MagicMock(side_effect=["simulated", "client"]),
        )
        flow = make_flow(2)
        rejected = QA_PushbackSchema(approved=False, rejection_reason="Fix.")
        crew, _ = run_phase(
            flow, 2, [crew_result(2, rejected, make_verified_papers())] * 2
        )
        assert crew.kickoff.call_count == 1
        assert flow.state.status == "ERROR_PHASE_2"
        assert "changed" in flow.state.current_human_dossier

    def test_planning_needs_no_setting(self, local_models):
        flow = make_flow(1)
        flow.generate_planning()
        assert flow.state.status == "WAITING_HUMAN_GATE_1"
        assert flow.state.generation_runs[-1].evidence_source == "none"
        assert local_models.seen


class TestStoredBeforeTheFirstRequest:
    """A killed process must not lose that an audit sent client evidence."""

    @pytest.fixture
    def audit(self, env):
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "client")
        env.setenv(SETTING, "1")
        flow = make_flow(2)
        sid = str(uuid.uuid4())
        session_manager.save_session(sid, "S3 audit")
        FlowRepository().save(sid, flow)
        set_flow(sid, flow)
        yield sid
        remove_flow(sid)

    def _stored(self, sid: str) -> dict:
        return session_manager._load()[sid]["state_snapshot"]

    def test_killed_process_leaves_the_audit_marked(self, env, local_models, audit):
        class Killed(BaseException):
            """Passes every ``except Exception``, so nothing is saved after it."""

        at_first_request = []

        def killed(*args, **kwargs):
            at_first_request.append(self._stored(audit))
            raise Killed

        env.setattr("swarm.llm_gateway.httpx.post", killed)
        with pytest.raises(Killed):
            sessions._run_phase(audit, "job", 2)

        assert at_first_request[0]["status"] == "RUNNING_PHASE_2"
        assert at_first_request[0]["evidence_source"] == "client"
        assert at_first_request[0]["generation_runs"][-1]["evidence_source"] == "client"

        remove_flow(audit)
        sessions.recover_interrupted_sessions()
        flow = get_flow(audit)
        assert flow is not None
        assert flow.state.status == "ERROR_PHASE_2"
        assert flow.state.generation_runs[-1].outcome == "error"
        env.delenv(SETTING)
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "simulated")
        flow.retry_phase(2, "Ivan In-Charge")
        flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert SETTING in flow.state.current_human_dossier

    @pytest.mark.parametrize("cause", ["disk full", "audit deleted"])
    def test_crew_does_not_start_when_it_cannot_be_stored(
        self, env, local_models, aws_reads, audit, cause
    ):
        flow = get_flow(audit)
        assert flow is not None
        if cause == "disk full":
            env.setattr(session_manager, "_save", MagicMock(side_effect=OSError(28)))
        else:
            session_manager.delete_session(audit)

        sessions._run_phase(audit, "job", 2)

        assert flow.state.status == "ERROR_PHASE_2"
        assert aws_reads == []
        assert local_models.seen == []
        # Nothing was read, so a retry against the emulator stays possible.
        assert flow.state.evidence_source == "none"


class TestLaterPhases:
    def _after_fieldwork(self, env, source: str) -> AuditFlow:
        """An audit whose fieldwork ran on ``source``, at Reporting, setting off."""
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: source)
        env.setenv(SETTING, "1")
        flow = make_flow(2)
        approve_earlier_gates(flow, 2)
        run_phase(flow, 2, [crew_result(2, APPROVED, make_verified_papers())])
        env.delenv(SETTING)
        flow.begin_phase_3("Ivan In-Charge")
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "simulated")
        return flow

    def test_report_on_client_evidence_is_refused(self, env, local_models):
        flow = self._after_fieldwork(env, "client")
        flow.generate_reporting()
        assert flow.state.status == "ERROR_PHASE_3"
        assert SETTING in flow.state.current_human_dossier
        assert local_models.seen == []

    def test_report_on_simulated_evidence_runs(self, env, local_models):
        flow = self._after_fieldwork(env, "simulated")
        flow.generate_reporting()
        assert flow.state.status == "WAITING_HUMAN_GATE_3"
        assert local_models.seen

    def test_audit_saved_before_the_source_was_recorded_is_refused(
        self, env, local_models
    ):
        flow = make_flow(3)
        flow.state.evidence_source = ""
        flow.generate_reporting()
        assert flow.state.status == "ERROR_PHASE_3"
        assert "could not be confirmed" in flow.state.current_human_dossier
        assert local_models.seen == []

    def test_rerun_on_the_emulator_does_not_clear_client_evidence(
        self, env, local_models
    ):
        # The reviewer's notes can quote the first run's evidence.
        flow = self._after_fieldwork(env, "client")
        flow.generate_reporting()
        env.setenv(SETTING, "1")
        flow.retry_phase(3, "Ivan In-Charge")
        flow.generate_reporting()
        env.delenv(SETTING)
        local_models.seen.clear()
        flow.return_for_rework(2, "Mona Manager", "alice-admin has no MFA", gate=3)
        flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert local_models.seen == []

    @pytest.mark.parametrize("stored", ["client", "unknown", "CLIENT", "prowler"])
    @pytest.mark.parametrize("demo", [False, True])
    def test_stored_source_is_not_replaced_by_a_lower_one(
        self, env, local_models, stored, demo
    ):
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "simulated")
        flow = make_flow(2)
        flow.state.evidence_source = stored
        if demo:
            env.setenv("DEMO_MODE", "1")
            env.setenv("DEMO_STEP_DELAY", "0")
            flow.generate_fieldwork()
            assert flow.state.status == "WAITING_HUMAN_GATE_2"
            env.delenv("DEMO_MODE")
            flow.return_for_rework(2, "Rita Reviewer", "alice-admin has no MFA")
        flow.generate_fieldwork()
        assert flow.state.status == "ERROR_PHASE_2"
        assert flow.state.evidence_source == stored
        assert local_models.seen == []


class TestAuditsFromAnOlderVersion:
    """Saved without an evidence source, with Fieldwork rejected or stopped."""

    def _retried(self, env, status: str, **state) -> AuditFlow:
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "simulated")
        flow = AuditFlow(initial_status=status)
        flow.state.racm_plan = make_racm()
        flow.state.qa_rejection_reason = "alice-admin has no MFA"
        for name, value in state.items():
            setattr(flow.state, name, value)
        flow.retry_phase(2, "Ivan In-Charge")
        flow.generate_fieldwork()
        return flow

    def _old_run(self, demo: bool):
        run = start_generation_run(2, [])
        run.client_evidence_allowed = None
        run.demo_mode = demo
        return run

    @pytest.mark.parametrize("status", ["QA_REJECTED_PHASE_2", "ERROR_PHASE_2"])
    @pytest.mark.parametrize("recorded", [False, True])
    def test_retry_is_refused(self, env, local_models, status, recorded):
        runs = [self._old_run(demo=False)] if recorded else []
        flow = self._retried(env, status, generation_runs=runs)
        assert flow.state.status == "ERROR_PHASE_2"
        assert "older version" in flow.state.current_human_dossier
        assert local_models.seen == []

    def test_one_real_run_among_demo_runs_is_refused(self, env, local_models):
        runs = [self._old_run(demo=True), self._old_run(demo=False)]
        flow = self._retried(env, "QA_REJECTED_PHASE_2", generation_runs=runs)
        assert flow.state.status == "ERROR_PHASE_2"
        assert local_models.seen == []

    def test_recorded_demo_audit_keeps_working(self, env, local_models):
        runs = [self._old_run(demo=True)]
        flow = self._retried(env, "QA_REJECTED_PHASE_2", generation_runs=runs)
        assert flow.state.status == "WAITING_HUMAN_GATE_2"
        assert flow.state.evidence_source == "simulated"

    def test_audit_waiting_at_gate_1_holds_no_evidence_yet(self, env, local_models):
        env.setattr("swarm.audit_flow.collected_evidence_source", lambda: "simulated")
        flow = AuditFlow(initial_status="WAITING_HUMAN_GATE_1")
        flow.state.racm_plan = make_racm()
        flow.begin_phase_2("Ivan In-Charge")
        assert flow.state.evidence_source == "none"
        flow.generate_fieldwork()
        assert flow.state.status == "WAITING_HUMAN_GATE_2"


# ── Setups that must keep working without the setting ────────────────────────


def test_demo_audit_needs_no_setting(env):
    env.setenv("DEMO_MODE", "1")
    env.setenv("DEMO_STEP_DELAY", "0")
    flow = AuditFlow()
    flow.generate_planning()
    flow.begin_phase_2("Ivan In-Charge")
    flow.generate_fieldwork()
    assert flow.state.status == "WAITING_HUMAN_GATE_2"
    assert flow.state.evidence_source == "demo"


def test_evaluation_runs_on_models_behind_a_localhost_server(
    clean_env, model_server, tmp_path, capsys
):
    """No API key: drafter and reviewer are a local server that may pass calls on."""
    env_file = tmp_path / "eval.env"
    env_file.write_text(
        "OLLAMA_MODEL=claude-opus-5-6\n"
        f"OLLAMA_BASE_URL={model_server.url}\n"
        "QA_LLM_MODEL=anthropic/claude-sonnet-5-6\n"  # pragma: allowlist secret
        f"QA_LLM_BASE_URL={model_server.url}\n"
    )
    for line in env_file.read_text().splitlines():
        name = line.partition("=")[0]
        clean_env.setenv(name, "")  # registered for restore at teardown
        clean_env.delenv(name)
    out = tmp_path / "out"

    code = eval_run.main(
        ["--env-file", str(env_file), "--out", str(out)]
        + ["--runs", "1", "--scenarios", "s01"]
    )

    printed = capsys.readouterr().out
    assert "Drafter: ollama/claude-opus-5-6 (chosen by OLLAMA_MODEL)" in printed
    assert "run 1: COMPLETED" in printed
    assert code == 0
    record = json.loads(next(out.glob("*/s01*/run-1/run.json")).read_text())
    sources = [r["evidence_source"] for r in record["generation_runs"]]
    assert sources == ["none", "simulated", "simulated"]
    qa_seeding = json.loads(next(out.glob("*/qa_seeding.json")).read_text())
    assert qa_seeding["decisions"]
    assert not any(d.get("error") for d in qa_seeding["decisions"])


@pytest.mark.parametrize("configured", ["global", "service", "config file"])
def test_harness_never_contacts_a_configured_aws_endpoint(
    clean_env, sts_server, tmp_path, configured
):
    """moto does not intercept such an endpoint: it could be a signing proxy."""
    proxy = sts_server(REAL_LOOKING_ACCOUNT)
    url = f"http://127.0.0.1:{proxy.port}"
    if configured == "global":
        clean_env.setenv("AWS_ENDPOINT_URL", url)
    elif configured == "service":
        clean_env.setenv("AWS_ENDPOINT_URL_IAM", url)
    else:
        config = tmp_path / "aws-config"
        config.write_text(f"[default]\nendpoint_url = {url}\n")
        clean_env.setenv("AWS_CONFIG_FILE", str(config))

    replay = json.loads(
        (
            Path(eval_run.__file__).parent
            / "fixtures/replay/s01-sox-access-no-password-policy.json"
        ).read_text()
    )
    scenario = select_scenarios(load_answer_key(), "s01")[0]
    record = {}
    with suppress(Exception):  # without the fix the stub's replies are errors
        record = run_scenario(
            scenario, 1, ReplayCrews(replay["runs"][0]), tmp_path / "run"
        )
    evidence = []

    def reviewer(seed_id, test_plan, collected, papers):
        evidence.append(collected)
        return {"approved": True, "rejection_reason": None}

    with suppress(Exception):
        run_qa_seeding(reviewer, 1, tmp_path)

    assert proxy.calls == []
    assert record["pipeline"]["completed"] is True
    assert '"without_mfa": 20' in evidence[0]
    assert "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" not in os.environ
