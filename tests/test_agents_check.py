"""Regression tests for .agents/check NUL-safe filename handling."""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECK_SCRIPT = REPO_ROOT / ".agents" / "check"
TEST_FILES = ["tests/test_a.py", "tests/test_b.py", "tests/eval/test_c.py"]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "core.quotePath", "true")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "tests" / "eval").mkdir(parents=True)
    for name in TEST_FILES:
        (repo / name).write_text("", encoding="utf-8")
    _git(repo, "add", "--", *TEST_FILES)


def _make_fake_bin(tmp_path: Path) -> tuple[Path, Path]:
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    log_file = tmp_path / "calls.jsonl"
    recorder = tmp_path / "record_call.py"
    recorder.write_text(
        "import json, os, sys\n"
        "log_path = sys.argv[1]\n"
        "tool = sys.argv[2]\n"
        "args = sys.argv[3:]\n"
        "with open(log_path, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'tool': tool, 'args': args, 'cwd': os.getcwd()}) + '\\n')\n",
        encoding="utf-8",
    )
    for tool in ("uv", "npm"):
        wrapper = fake_bin / tool
        wrapper.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(sys.executable)} {shlex.quote(str(recorder))} "
            f'{shlex.quote(str(log_file))} {shlex.quote(tool)} "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
    return fake_bin, log_file


def _run_check(
    repo: Path, fake_bin: Path, log_file: Path
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    if log_file.exists():
        log_file.unlink()
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    result = subprocess.run(
        [str(CHECK_SCRIPT)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    calls = (
        [
            json.loads(line)
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line
        ]
        if log_file.exists()
        else []
    )
    return result, calls


def _pre_commit_files(calls: list[dict]) -> list[str] | None:
    for call in calls:
        args = call["args"]
        if call["tool"] == "uv" and "pre-commit" in args and "--files" in args:
            return args[args.index("--files") + 1 :]
    return None


def test_agents_check_preserves_special_filenames_and_skips_empty_readonly_placeholders(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)

    tracked_files = [
        "tracked_café.txt",
        " tracked_leading.txt",
        r"tracked\slash.txt",
        "deleted.txt",
    ]
    for name in tracked_files:
        (repo / name).write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "--", *tracked_files)
    _git(repo, "commit", "-m", "initial")

    # Modify tracked files with accents, leading space, and backslash; delete one.
    for name in tracked_files[:-1]:
        (repo / name).write_text("v2\n", encoding="utf-8")
    (repo / "deleted.txt").unlink()

    # Untracked files with accents, leading space, backslash, and leading dash.
    for name in ("café.txt", " leading.txt", r"a\b.txt", "-n.txt"):
        (repo / name).write_text("hello\n", encoding="utf-8")

    # Sandbox placeholder: empty + read-only must be skipped.
    placeholder = repo / ".mcp.json"
    placeholder.write_bytes(b"")
    placeholder.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    # Non-empty read-only and empty writable untracked files must still be checked.
    readonly_nonempty = repo / "readonly_nonempty.txt"
    readonly_nonempty.write_text("keep\n", encoding="utf-8")
    readonly_nonempty.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    (repo / "empty_writable.txt").write_bytes(b"")

    fake_bin, log_file = _make_fake_bin(tmp_path)
    result, calls = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 0, result.stdout + result.stderr
    files = _pre_commit_files(calls)
    assert files is not None
    assert set(files) == {
        "tracked_café.txt",
        " tracked_leading.txt",
        r"tracked\slash.txt",
        "café.txt",
        " leading.txt",
        r"a\b.txt",
        "./-n.txt",
        "readonly_nonempty.txt",
        "empty_writable.txt",
    }
    assert ".mcp.json" not in files
    assert "deleted.txt" not in files


def test_agents_check_frontend_detection_handles_newlines_and_real_frontend_files(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    (repo / "frontend").mkdir()
    (repo / "frontend" / "keep.txt").write_text("ok\n", encoding="utf-8")
    _git(repo, "add", "README.md", "frontend/keep.txt")
    _git(repo, "commit", "-m", "initial")

    # A filename containing an embedded newline followed by "frontend/" must NOT trigger npm.
    spoof_name = "note\nfrontend/fake.txt"
    (repo / spoof_name).parent.mkdir(parents=True, exist_ok=True)
    (repo / spoof_name).write_text("not frontend\n", encoding="utf-8")

    fake_bin, log_file = _make_fake_bin(tmp_path)
    result, calls = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 0, result.stdout + result.stderr
    assert _pre_commit_files(calls) == [spoof_name]
    assert [c for c in calls if c["tool"] == "npm"] == []

    # A real frontend file (even with an accent) MUST trigger npm lint and test.
    (repo / "frontend" / "café.ts").write_text(
        "export const x = 1;\n", encoding="utf-8"
    )
    result, calls = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 0, result.stdout + result.stderr
    files = _pre_commit_files(calls)
    assert files is not None
    assert set(files) == {spoof_name, "frontend/café.ts"}
    npm_calls = [c["args"] for c in calls if c["tool"] == "npm"]
    assert npm_calls == [["run", "--silent", "lint"], ["test", "--silent"]]


def test_agents_check_skips_pre_commit_when_only_empty_readonly_placeholder_exists(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")

    placeholder = repo / ".mcp.json"
    placeholder.write_bytes(b"")
    placeholder.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    fake_bin, log_file = _make_fake_bin(tmp_path)
    result, calls = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 0, result.stdout + result.stderr
    assert _pre_commit_files(calls) is None
    uv_calls = [c["args"] for c in calls if c["tool"] == "uv"]
    assert uv_calls[0] == ["run", "--frozen", "pyright", "src/", "evals/"]
    pytest_args = "run --frozen python -m pytest -q -x -p no:cacheprovider".split()
    tested = []
    for args in uv_calls[1:]:
        assert args[: len(pytest_args)] == pytest_args
        tested += args[len(pytest_args) :]
    assert sorted(tested) == sorted(TEST_FILES)
    assert [c for c in calls if c["tool"] == "npm"] == []


def test_agents_check_fails_and_shows_the_output_when_one_test_process_fails(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _git(repo, "commit", "-m", "initial")

    fake_bin, log_file = _make_fake_bin(tmp_path)
    (fake_bin / "uv").write_text(
        "#!/bin/sh\n"
        'case "$*" in *test_b.py*) echo "FAILED test_b"; echo "1 failed"; exit 1;; esac\n'
        'case "$*" in *test_*) sleep 0.3; printf "%05000d in 1s\\n" 0;; esac\n',
        encoding="utf-8",
    )
    result, _ = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 1
    # The stop hook shows only the end of the output, and test_b fails first.
    shown = result.stdout[-4000:]
    assert "FAILED test_b" in shown
    assert "Failed test files:\ntests/test_b.py\n" in shown
    assert "FAILED: run_tests" in shown


def test_agents_check_fails_when_there_are_no_test_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _git(repo, "commit", "-m", "initial")
    for name in TEST_FILES:
        (repo / name).unlink()

    fake_bin, log_file = _make_fake_bin(tmp_path)
    result, _ = _run_check(repo, fake_bin, log_file)

    assert result.returncode == 1
    assert "no test files found" in result.stdout
