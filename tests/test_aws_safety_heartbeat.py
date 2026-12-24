"""Tests for aws_safety_heartbeat.py: no output path prints an account ID."""

import os
import sys
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import aws_safety_heartbeat  # noqa: E402

ACCOUNT_ID = "123456789012"
ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/auditor"


@pytest.mark.parametrize(
    "error",
    [
        ClientError(
            {"Error": {"Code": "AccessDenied", "Message": f"{ARN} is not authorized"}},
            "GetCallerIdentity",
        ),
        RuntimeError(f"unexpected failure for {ARN}"),
    ],
    ids=["client-error", "unexpected-error"],
)
def test_error_paths_redact_the_account_id(error, capsys):
    with patch("aws_safety_heartbeat.boto3.client", side_effect=error):
        aws_safety_heartbeat.check_budget_safety()
    out = capsys.readouterr().out
    assert "user/auditor" in out
    assert "[REDACTED]" in out
    assert ACCOUNT_ID not in out
