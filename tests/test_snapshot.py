"""PW-10: snapshots never persist secrets verbatim, are 0600, and env-diff
evidence is redacted even for legacy raw snapshots."""
import json
import os
import stat
from pathlib import Path

import pytest

import pipewatch
from conftest import run_cli


def _snap(environment, salt=None):
    return pipewatch.EnvSnapshot("2026-01-01T00:00:00+00:00", environment, {}, salt)


def test_database_url_password_not_written(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://admin:hunter2@db.example/app")
    snap = pipewatch.capture_snapshot()
    out = tmp_path / "snap.json"
    pipewatch.save_snapshot(snap, out)

    text = out.read_text()
    assert "hunter2" not in text
    assert "admin:" not in text
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_credential_named_var_fingerprinted(monkeypatch):
    monkeypatch.setenv("MY_API_TOKEN", "plain-secret-value")
    snap = pipewatch.capture_snapshot("s" * 32)
    assert snap.environment["MY_API_TOKEN"].startswith("<sha256:")
    assert "plain-secret-value" not in json.dumps(snap.environment)


def test_credential_rotation_is_reported_as_drift(monkeypatch):
    salt = "s" * 32
    monkeypatch.setenv("MY_API_TOKEN", "hunter2")
    first = pipewatch.capture_snapshot(salt)
    monkeypatch.setenv("MY_API_TOKEN", "hunter3")
    second = pipewatch.capture_snapshot(salt)
    diff = pipewatch.diff_snapshots(first, second)
    assert "MY_API_TOKEN" in diff.changed_vars
    assert "hunter2" not in json.dumps(first.environment)
    assert "hunter3" not in json.dumps(second.environment)


def test_same_value_same_salt_matches_different_value_does_not():
    a = pipewatch._snapshot_env_value("X", "value", "salt")
    b = pipewatch._snapshot_env_value("X", "value", "salt")
    c = pipewatch._snapshot_env_value("X", "other", "salt")
    assert a == b
    assert a != c


def test_non_allowlisted_var_digested(monkeypatch):
    monkeypatch.setenv("SOME_RANDOM_SETTING", "value-under-a-boring-name")
    snap = pipewatch.capture_snapshot()
    assert snap.environment["SOME_RANDOM_SETTING"].startswith("<sha256:")


def test_allowlisted_structural_var_kept(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    snap = pipewatch.capture_snapshot()
    assert snap.environment["PATH"] == "/usr/bin:/bin"


def test_url_userinfo_redaction():
    assert (pipewatch._redact_url_userinfo("postgres://u:p@h/db")
            == "postgres://***@h/db")
    assert (pipewatch._redact_url_userinfo("https://token@example.com/x")
            == "https://***@example.com/x")
    assert pipewatch._redact_url_userinfo("/usr/bin:/bin") == "/usr/bin:/bin"


def test_snapshot_mode_is_0600_even_with_permissive_umask(tmp_path):
    out = tmp_path / "snap.json"
    old = os.umask(0o000)
    try:
        pipewatch.save_snapshot(_snap({"A": "b"}), out)
    finally:
        os.umask(old)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_env_diff_findings_do_not_leak_values():
    base = _snap({"DATABASE_URL": "postgres://admin:hunter2@db/app"})
    cur = _snap({"DATABASE_URL": "postgres://admin:hunter3@db/app"})
    findings = pipewatch._findings_from_env(pipewatch.diff_snapshots(base, cur))
    rendered = json.dumps(findings)
    assert "hunter2" not in rendered and "hunter3" not in rendered
    assert "<redacted>" in rendered


def test_env_diff_legacy_raw_snapshot_is_redacted_at_display():
    base = _snap({"DATABASE_URL": "postgres://admin:hunter2@db/app"})
    cur = _snap({"DATABASE_URL": "postgres://admin:hunter3@db/app"})
    findings = pipewatch._findings_from_env(pipewatch.diff_snapshots(base, cur))
    rendered = json.dumps(findings)
    assert "hunter2" not in rendered and "hunter3" not in rendered


def test_env_diff_does_not_double_hash_stored_digests():
    stored = "<sha256:" + "a" * 32 + ">"
    base = _snap({"SOME_SETTING": stored})
    cur = _snap({"SOME_SETTING": "<sha256:" + "b" * 32 + ">"})
    findings = pipewatch._findings_from_env(pipewatch.diff_snapshots(base, cur))
    evidence = findings[0]["evidence"]
    # The stored digest is shown as-is, not hashed again.
    assert stored in evidence
    assert pipewatch._display_env_value("SOME_SETTING", stored) == stored


def test_load_snapshot_malformed(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("[]")
    with pytest.raises(SystemExit) as exc:
        pipewatch.load_snapshot(p)
    assert exc.value.code == 2

    p.write_text("{not json")
    with pytest.raises(SystemExit):
        pipewatch.load_snapshot(p)

    with pytest.raises(SystemExit):
        pipewatch.load_snapshot(tmp_path / "missing.json")


def test_load_snapshot_roundtrip(tmp_path):
    snap = _snap({"PATH": "/bin"})
    out = tmp_path / "s.json"
    pipewatch.save_snapshot(snap, out)
    loaded = pipewatch.load_snapshot(out)
    assert loaded.environment == {"PATH": "/bin"}


def test_opaque_secret_rotation_is_reported_as_drift(monkeypatch):
    salt = "s" * 32
    monkeypatch.setenv("SOME_BLOB", "A" * 40)
    first = pipewatch.capture_snapshot(salt)
    monkeypatch.setenv("SOME_BLOB", "B" * 40)
    second = pipewatch.capture_snapshot(salt)
    assert "SOME_BLOB" in pipewatch.diff_snapshots(first, second).changed_vars
    assert "A" * 40 not in json.dumps(first.environment)


def test_snapshot_salt_reused_from_existing_file(tmp_path, monkeypatch):
    monkeypatch.delenv("PIPEWATCH_HMAC_KEY", raising=False)
    out = tmp_path / "s.json"
    s1 = pipewatch.capture_snapshot(pipewatch._snapshot_salt(out))
    pipewatch.save_snapshot(s1, out)
    s2 = pipewatch.capture_snapshot(pipewatch._snapshot_salt(out))
    assert s2.salt == s1.salt
    assert pipewatch.load_snapshot(out).salt == s1.salt


def test_snapshot_salt_from_hmac_key(monkeypatch):
    monkeypatch.setenv("PIPEWATCH_HMAC_KEY", "k")
    assert pipewatch._snapshot_salt() == pipewatch._snapshot_salt(Path("/nonexistent"))


def test_salt_mismatch_does_not_report_false_drift():
    value = "same-secret"
    base = _snap({"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", value, "a" * 32)},
                 salt="a" * 32)
    cur = _snap({"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", value, "b" * 32)},
                salt="b" * 32)
    diff = pipewatch.diff_snapshots(base, cur)
    assert diff.changed_vars == {}
    assert any("different salts" in w for w in diff.warnings)


def test_salt_mismatch_still_reports_presence_changes():
    base = _snap({"OLD": pipewatch._snapshot_env_value("OLD", "x", "a" * 32)}, salt="a" * 32)
    cur = _snap({"NEW": pipewatch._snapshot_env_value("NEW", "y", "b" * 32)}, salt="b" * 32)
    diff = pipewatch.diff_snapshots(base, cur)
    assert "NEW" in diff.new_vars
    assert diff.removed_vars == ["OLD"]


def test_same_salt_real_change_still_reported():
    base = _snap({"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", "one", "a" * 32)},
                 salt="a" * 32)
    cur = _snap({"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", "two", "a" * 32)},
                salt="a" * 32)
    diff = pipewatch.diff_snapshots(base, cur)
    assert "SOME_BLOB" in diff.changed_vars
    assert diff.warnings == []


def test_salt_mismatch_still_compares_raw_structural_values():
    base = _snap({"PATH": "/bin:/usr/bin"}, salt="a" * 32)
    cur = _snap({"PATH": "/bin:/usr/bin"}, salt="b" * 32)
    assert pipewatch.diff_snapshots(base, cur).changed_vars == {}
    evil = _snap({"PATH": "/evil"}, salt="b" * 32)
    assert "PATH" in pipewatch.diff_snapshots(base, evil).changed_vars


def test_env_diff_cli_reports_salt_mismatch_warning(tmp_path):
    base_path, cur_path = tmp_path / "base.json", tmp_path / "cur.json"
    pipewatch.save_snapshot(_snap(
        {"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", "same", "a" * 32)},
        salt="a" * 32), base_path)
    pipewatch.save_snapshot(_snap(
        {"SOME_BLOB": pipewatch._snapshot_env_value("SOME_BLOB", "same", "b" * 32)},
        salt="b" * 32), cur_path)
    res = run_cli("env-diff", str(base_path), "--current-snapshot", str(cur_path), "--json")
    assert res.returncode == 0
    report = json.loads(res.stdout)
    assert report["findings"] == []
    assert any("different salts" in w for w in report.get("warnings", []))


def test_snapshot_output_missing_directory_is_clean_error(tmp_path):
    res = run_cli("snapshot", "--output", str(tmp_path / "missing" / "s.json"))
    assert res.returncode == 2
    assert "cannot write snapshot" in res.stderr
    assert "Traceback" not in res.stderr
