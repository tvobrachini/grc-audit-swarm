"""The evidence export: every vault record that a finding cites, as a ZIP.

``evidence.md`` lists the records and says how to recompute a digest. The text
of each record that verifies is a file of its own, byte for byte as the digest
covers it, because neither a spreadsheet cell nor Markdown would keep it so. A
record that is missing or does not verify is listed without its text.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from api.exports import ExportContext, _md_cell, _one_line, sanitize_report
from api.models import replace_surrogates
from swarm.evidence import (
    _HMAC_KEY_LABEL,
    EvidenceView,
    canonical_metadata,
    read_evidence,
)
from swarm.review_decisions import with_missing_findings
from swarm.schema import (
    AuditFindingSchema,
    RiskControlMatrixSchema,
    WorkingPaperSchema,
)

_READ_FILES = """\
import hashlib, pathlib
for path in sorted(pathlib.Path("records").glob("*.txt")):
    data = path.read_bytes()
    metadata = path.with_suffix(".metadata.json")
    if metadata.exists():
        data += b"\\0" + metadata.read_bytes()
"""
_PLAIN_DIGEST = """\
    print(path.stem, hashlib.sha256(data).hexdigest())
"""
_KEYED_DIGEST = f"""\
    import base64, hmac, os
    secret = base64.urlsafe_b64decode(os.environ["VAULT_ENCRYPTION_KEY"])
    key = hmac.new(secret, {_HMAC_KEY_LABEL!r}, "sha256").digest()
    print(path.stem, hmac.new(key, data, "sha256").hexdigest())
"""


def _lines_text(ranges: list[list[int]]) -> str:
    """``line 5`` or ``lines 6, 9-12``; ``and n more`` after the first 50."""
    parts = [str(a) if a == b else f"{a}-{b}" for a, b in ranges[:50]]
    one = len(ranges) == 1 and ranges[0][0] == ranges[0][1]
    more = f" and {len(ranges) - 50} more" if len(ranges) > 50 else ""
    return ("line " if one else "lines ") + ", ".join(parts) + more


def _digest_section(views: list[EvidenceView]) -> list[str]:
    algorithms = {v.digest_algorithm for v in views}
    lines = [
        "## How to recompute a digest",
        "",
        "The digest covers the bytes of `records/<vault ID>.txt`, then, if the "
        "record has a `records/<vault ID>.metadata.json`, one zero byte and the "
        "bytes of that file. It does not cover the source and the collection time. "
        "Unpack the archive and run this in its folder, with Python 3:",
        "",
    ]
    if algorithms != {"hmac-sha256"}:
        lines += ["```python", *(_READ_FILES + _PLAIN_DIGEST).splitlines(), "```", ""]
    if "hmac-sha256" in algorithms:
        lines += [
            "For the digests marked hmac-sha256 the key is needed: they are "
            "HMAC-SHA256, keyed from the VAULT_ENCRYPTION_KEY of the installation "
            "that collected the evidence. Ask its operator to run this, with the key "
            "in the environment:",
            "",
            "```python",
            *(_READ_FILES + _KEYED_DIGEST).splitlines(),
            "```",
            "",
        ]
    if "sha256" in algorithms:
        lines += [
            "A sha256 digest shows that a record was not damaged. It does not show "
            "that nobody changed it: whoever can change the stored record can also "
            "replace the digest.",
            "",
        ]
    return lines


def _record_section(
    vault_id: str, view: EvidenceView | None, citing: list[AuditFindingSchema]
) -> list[str]:
    lines = [sanitize_report(f"## Record {_one_line(vault_id)}"), ""]
    if view is None:
        lines += ["**NOT FOUND**: the vault has no record with this ID for this audit."]
    elif view.problem:
        lines += [
            f"**DOES NOT VERIFY**: {view.problem}. Its text is left out, and the "
            "fields below are what the stored record says."
        ]
    else:
        lines += [f"Verifies. Text: `records/{view.vault_id}.txt`"]
    lines.append("")
    if view:
        collection = view.collection_status or "not recorded"
        if view.failed_lines:
            collection += (
                f"; {_lines_text(view.failed_lines)} of the text rest on a failed "
                "read and are not evidence"
            )
        fields = {
            "Source": view.source,
            "Operation": view.operation,
            "Region": view.region,
            "Collected at (UTC)": view.collected_at,
            "Caller": view.caller_identity,
            "Collection": collection,
            f"Digest ({view.digest_algorithm})": view.digest,
        }
        lines += ["| Field | Value |", "|---|---|"]
        lines += [
            f"| {name} | {_md_cell(value or 'not recorded')} |"
            for name, value in fields.items()
        ]
        lines.append("")
    for finding in citing:
        quote = finding.exact_quote_from_evidence
        if not quote.strip():
            text = f"{_one_line(finding.control_id)} cites this record without a quote."
            lines += [sanitize_report(text), ""]
            continue
        places = view.quote_lines(quote) if view else []
        found = (
            f"found at {_lines_text(places)} of the text" if places else "NOT VERIFIED"
        )
        lines.append(
            sanitize_report(f"Quote cited by {_one_line(finding.control_id)}, {found}:")
        )
        # An indented block shows the quote as it is; nothing in it is rendered.
        lines += ["", *(f"    {line}" for line in quote.splitlines()), ""]
    return lines


def evidence_zip(
    papers: WorkingPaperSchema,
    ctx: ExportContext,
    racm: RiskControlMatrixSchema | None,
    trail_verification: Mapping[str, Any],
) -> bytes:
    findings = with_missing_findings(papers, racm).findings
    citing: dict[str, list[AuditFindingSchema]] = {}
    for f in findings:
        if f.vault_id_reference:
            citing.setdefault(f.vault_id_reference, []).append(f)
    views = {
        vault_id: read_evidence(vault_id, session_id=ctx.session_id, cited=True)
        for vault_id in citing
    }
    found = [v for v in views.values() if v and v.verified]
    without = [_one_line(f.control_id) for f in findings if not f.vault_id_reference]
    lines = [
        sanitize_report(f"# Evidence Records — {_one_line(ctx.session_name)}"),
        "",
        "> This file holds client data as it was collected. 12-digit AWS account "
        "numbers were replaced with [REDACTED] before it was stored.",
        ">",
        f"> Working papers: {ctx.artifact_state(2)} (session status {ctx.status}).",
        ">",
        sanitize_report(
            "> Trail verification at export: "
            f"{trail_verification['status']} "
            f"({_one_line(trail_verification['detail'])})"
        ),
        "",
        f"Session ID: {ctx.session_id}. Exported at (UTC): "
        f"{datetime.now(UTC).isoformat(timespec='seconds')}.",
        "",
        f"Records that verify: {len(found)} of {len(views)}.",
        "",
    ]
    if without:
        lines += [
            sanitize_report(
                f"Findings that cite no evidence record: {', '.join(without)}."
            ),
            "",
        ]
    for vault_id, view in views.items():
        lines += _record_section(vault_id, view, citing[vault_id])
    if found:
        lines += _digest_section(found)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        index = replace_surrogates("\n".join(lines))
        archive.writestr("evidence.md", index.encode("utf-8"))
        for view in found:
            name = f"records/{view.vault_id}"
            archive.writestr(f"{name}.txt", str(view.text).encode("utf-8"))
            metadata = view.record.get("metadata")
            if metadata:
                archive.writestr(
                    f"{name}.metadata.json",
                    canonical_metadata(metadata).encode("utf-8"),
                )
    return buf.getvalue()
