"""PW-I9: Ed25519 detached signatures for the baseline (ssh-keygen backend).

Keys are throwaway and generated inside tmp_path; the whole module skips when
ssh-keygen is not installed. No test ever writes or asserts on real key
material beyond checking that the private key body never reaches output.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import pipewatch
from conftest import commit_all, head, run_cli

SSH_KEYGEN = shutil.which("ssh-keygen")
pytestmark = pytest.mark.skipif(
    SSH_KEYGEN is None, reason="ssh-keygen is required for signature tests")


@pytest.fixture
def signing(tmp_path):
    """A throwaway Ed25519 key and an allowed_signers anchor for it."""
    key = tmp_path / "signing" / "id_ed25519"
    key.parent.mkdir()
    r = subprocess.run(
        [SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "signer@example.com",
         "-f", str(key)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"ssh-keygen cannot create an ed25519 key: {r.stderr}")
    pub = Path(str(key) + ".pub").read_text().strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f'signer@example.com namespaces="file" {pub}\n')
    return key, allowed


def sign_file(key: Path, path: Path, namespace: str = "file") -> Path:
    r = subprocess.run(
        [SSH_KEYGEN, "-Y", "sign", "-f", str(key), "-n", namespace, str(path)],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return Path(str(path) + ".sig")


def _record_baseline(repo: Path, env: dict | None = None) -> None:
    res = run_cli("baseline", str(repo), env=env)
    assert res.returncode == 0, res.stderr


def _scan(repo: Path, *args: str, env: dict | None = None):
    return run_cli("scan", "--json", *args, str(repo), env=env)


# ── happy path ───────────────────────────────────────────────────────────────

def test_signature_roundtrip_via_cli(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    res = run_cli("sign", str(repo / ".pipewatch_baseline"), "--key", str(key))
    assert res.returncode == 0, res.stderr
    assert (repo / ".pipewatch_baseline.sig").is_file()

    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 0, res.stderr
    assert "not signed" not in res.stderr
    json.loads(res.stdout)


def test_default_allowed_signers_when_present(repo, signing):
    key, allowed = signing
    (repo / ".github" / "allowed_signers").write_text(allowed.read_text())
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo)
    assert res.returncode == 0, res.stderr


def test_allowed_signers_env_var(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, env={"PIPEWATCH_ALLOWED_SIGNERS": str(allowed)})
    assert res.returncode == 0, res.stderr


def test_anchor_precedence_cli_over_env_over_repo(repo, signing, tmp_path):
    """--allowed-signers > PIPEWATCH_ALLOWED_SIGNERS > .github/allowed_signers."""
    key, allowed = signing  # the anchor that actually matches the signature
    other = tmp_path / "other" / "id_ed25519"
    other.parent.mkdir()
    subprocess.run(
        [SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "other@example.com",
         "-f", str(other)], check=True, capture_output=True)
    (repo / ".github" / "allowed_signers").write_text(
        'other@example.com namespaces="file" '
        f"{Path(str(other) + '.pub').read_text().strip()}\n")
    missing = tmp_path / "missing_signers"
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")

    # CLI wins over a (missing) env anchor.
    res = _scan(repo, "--allowed-signers", str(allowed),
                env={"PIPEWATCH_ALLOWED_SIGNERS": str(missing)})
    assert res.returncode == 0, res.stderr

    # Env wins over the repository default (which holds a different key).
    res = _scan(repo, env={"PIPEWATCH_ALLOWED_SIGNERS": str(allowed)})
    assert res.returncode == 0, res.stderr

    # Sanity: the repository default alone cannot verify this signature.
    res = _scan(repo, env={"PIPEWATCH_ALLOWED_SIGNERS": ""})
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_signature_with_hmac_signed_baseline_accepted(repo, signing):
    """An HMAC-signed baseline plus a valid Ed25519 signature is accepted."""
    key, allowed = signing
    _record_baseline(repo, env={"PIPEWATCH_HMAC_KEY": "test-hmac-key"})
    assert "hmac" in json.loads((repo / ".pipewatch_baseline").read_text())
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, "--allowed-signers", str(allowed),
                env={"PIPEWATCH_HMAC_KEY": "test-hmac-key"})
    assert res.returncode == 0, res.stderr


# ── stale signature handling ────────────────────────────────────────────────

def test_baseline_removes_stale_signature_and_notes_it(repo, signing):
    key, _ = signing
    _record_baseline(repo)
    sig = sign_file(key, repo / ".pipewatch_baseline")
    assert sig.is_file()
    res = run_cli("baseline", str(repo))
    assert res.returncode == 0, res.stderr
    assert not sig.exists()
    assert "removed stale signature" in res.stderr


def test_baseline_without_signature_prints_no_removal_note(repo):
    res = run_cli("baseline", str(repo))
    assert res.returncode == 0, res.stderr
    assert "removed stale signature" not in res.stderr


# ── refusals: bad file, bad signature, bad anchor ────────────────────────────

def test_tampered_baseline_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    bf = repo / ".pipewatch_baseline"
    bf.write_text(bf.read_text().replace(head(repo), "0" * 40))
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_tampered_signature_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sig = sign_file(key, repo / ".pipewatch_baseline")
    lines = sig.read_text().splitlines()
    body = next(i for i, line in enumerate(lines)
                if line and not line.startswith("-----"))
    lines[body] = ("A" if lines[body][0] != "A" else "B") + lines[body][1:]
    sig.write_text("\n".join(lines) + "\n")
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_wrong_identity_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, "--allowed-signers", str(allowed),
                "--signer-identity", "nobody@example.com")
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_wrong_namespace_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline", namespace="git")
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_signature_replayed_from_another_baseline_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sig = sign_file(key, repo / ".pipewatch_baseline")
    old_sig = sig.read_bytes()
    (repo / "x").write_text("x")
    commit_all(repo)
    _record_baseline(repo)  # new content, save_baseline drops the stale sig
    sig.write_bytes(old_sig)  # replay the old signature over the new baseline
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "signature verification failed" in res.stderr


def test_signature_without_anchor_refused(repo, signing):
    key, _ = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, env={"PIPEWATCH_ALLOWED_SIGNERS": ""})
    assert res.returncode == 2
    assert "no allowed-signers anchor" in res.stderr


def test_explicitly_configured_missing_anchor_refused(repo, signing):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, "--allowed-signers", str(allowed) + ".missing")
    assert res.returncode == 2
    assert "does not exist" in res.stderr


# ── anchor without a signature ───────────────────────────────────────────────

def test_unsigned_baseline_with_anchor_warns(repo, signing):
    _, allowed = signing
    _record_baseline(repo)
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 0, res.stderr
    assert "not signed" in res.stderr
    json.loads(res.stdout)  # stdout stays pure JSON


def test_require_signature_refuses_unsigned(repo, signing):
    _, allowed = signing
    _record_baseline(repo)
    res = _scan(repo, "--allowed-signers", str(allowed), "--require-signature")
    assert res.returncode == 2
    assert "--require-signature" in res.stderr


def test_unsigned_without_anchor_is_unchanged(repo):
    _record_baseline(repo)
    res = _scan(repo, env={"PIPEWATCH_ALLOWED_SIGNERS": ""})
    assert res.returncode == 0, res.stderr
    assert "not signed" not in res.stderr


# ── HMAC interaction ────────────────────────────────────────────────────────

def test_hmac_v2_baseline_accepted_without_signature(repo, env_key):
    _record_baseline(repo)
    assert json.loads((repo / ".pipewatch_baseline").read_text())["hmac_version"] == 2
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 0, res.stderr


def test_hmac_v1_legacy_baseline_accepted_without_signature(repo, env_key):
    sha = head(repo)
    ts = "2026-01-01T00:00:00+00:00"
    data = {"commit": sha, "timestamp": ts,
            "hmac": pipewatch._hmac_sign(sha, ts, "test-hmac-key")}
    (repo / ".pipewatch_baseline").write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 0, res.stderr
    assert "legacy HMAC v1" in res.stderr
    json.loads(res.stdout)


def test_hmac_wrong_with_key_fails(repo, env_key):
    _record_baseline(repo)
    bf = repo / ".pipewatch_baseline"
    data = json.loads(bf.read_text())
    data["commit"] = "0" * 40
    bf.write_text(json.dumps(data))
    res = run_cli("scan", "--json", str(repo))
    assert res.returncode == 2
    assert "HMAC verification failed" in res.stderr


def test_ed25519_valid_hmac_field_no_key_warns(repo, signing):
    key, allowed = signing
    _record_baseline(repo, env={"PIPEWATCH_HMAC_KEY": "test-hmac-key"})
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, "--allowed-signers", str(allowed),
                env={"PIPEWATCH_HMAC_KEY": ""})
    assert res.returncode == 0, res.stderr
    assert "legacy HMAC" in res.stderr


def test_ed25519_valid_does_not_excuse_wrong_hmac(repo, signing):
    key, allowed = signing
    _record_baseline(repo, env={"PIPEWATCH_HMAC_KEY": "right-key"})
    sign_file(key, repo / ".pipewatch_baseline")
    res = _scan(repo, "--allowed-signers", str(allowed),
                env={"PIPEWATCH_HMAC_KEY": "wrong-key"})
    assert res.returncode == 2
    assert "HMAC verification failed" in res.stderr


# ── environment / filesystem edge cases ─────────────────────────────────────

def test_missing_ssh_keygen_refuses(repo, signing, monkeypatch, capsys):
    key, allowed = signing
    _record_baseline(repo)
    sign_file(key, repo / ".pipewatch_baseline")
    monkeypatch.setattr(pipewatch.shutil, "which", lambda name: None)
    with pytest.raises(SystemExit) as exc:
        pipewatch.load_baseline(repo, None, allowed_signers=str(allowed))
    assert exc.value.code == 2
    assert "ssh-keygen" in capsys.readouterr().err


@pytest.mark.parametrize("kind,message", [
    ("dir", "is not a regular file"),
    ("fifo", "is not a regular file"),
    ("broken-symlink", "is a symlink"),
])
def test_non_regular_signature_refused(repo, signing, kind, message):
    _, allowed = signing
    _record_baseline(repo)
    sig = repo / ".pipewatch_baseline.sig"
    if kind == "dir":
        sig.mkdir()
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("no mkfifo on this platform")
        os.mkfifo(sig)
    else:
        sig.symlink_to(repo / "does-not-exist")
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "baseline signature" in res.stderr
    assert message in res.stderr


def test_oversized_baseline_refused(repo):
    (repo / ".pipewatch_baseline").write_bytes(
        b"a" * (pipewatch._MAX_BASELINE_BYTES + 1))
    res = _scan(repo)
    assert res.returncode == 2
    assert "implausibly large" in res.stderr


def test_oversized_signature_refused(repo, signing):
    _, allowed = signing
    _record_baseline(repo)
    (repo / ".pipewatch_baseline.sig").write_bytes(
        b"-" * (pipewatch._MAX_SIGNATURE_BYTES + 1))
    res = _scan(repo, "--allowed-signers", str(allowed))
    assert res.returncode == 2
    assert "implausibly large" in res.stderr


def test_verified_bytes_are_the_parsed_bytes(repo, signing, monkeypatch):
    """Swapping the baseline right before verification cannot change what is
    parsed: the one read that was verified is the one that is used."""
    key, allowed = signing
    _record_baseline(repo)
    bf = repo / ".pipewatch_baseline"
    original = bf.read_bytes()
    sign_file(key, bf)
    real_verify = pipewatch._verify_ssh_signature
    seen = {}

    def swapping_verify(data, signature, anchor, identity):
        seen["verified"] = data
        bf.write_text("0" * 40 + "\n")  # attacker swaps the file mid-flight
        return real_verify(data, signature, anchor, identity)

    monkeypatch.setattr(pipewatch, "_verify_ssh_signature", swapping_verify)
    commit = pipewatch.load_baseline(repo, None, allowed_signers=str(allowed))
    assert seen["verified"] == original
    assert commit == head(repo)
    assert bf.read_bytes() != original


def test_no_key_material_in_output(repo, signing):
    key, allowed = signing
    private = key.read_text()
    payload = "".join(line for line in private.splitlines()
                      if line and not line.startswith("-----"))
    _record_baseline(repo)
    sign_out = run_cli("sign", str(repo / ".pipewatch_baseline"), "--key", str(key))
    scan_out = _scan(repo, "--allowed-signers", str(allowed))
    assert sign_out.returncode == 0, sign_out.stderr
    assert scan_out.returncode == 0, scan_out.stderr
    for res in (sign_out, scan_out):
        assert payload not in res.stdout
        assert payload not in res.stderr
        assert "PRIVATE KEY" not in res.stdout
        assert "PRIVATE KEY" not in res.stderr
