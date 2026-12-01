"""The container's first start (bgpcanary/container.py): the initial admin account, its password file, and whether the
log shows that password (BGPCANARY_HIDE_INITIAL_PASSWORD)."""
import os
import re

import pytest

from bgpcanary import auth, container, db


def start(tmp_path, capsys):
    """One container start on the data directory `tmp_path`: (what it printed, the password in its file or None)."""
    container.initial_admin(str(tmp_path / "bgpcanary.db"))
    out = capsys.readouterr()
    f = tmp_path / "initial-admin-password"
    pw = re.search(r"^password: (\S+)$", f.read_text(encoding="utf-8"), re.M).group(1) if f.exists() else None
    return out.out + out.err, pw


def admin(tmp_path):
    conn = db.connect(str(tmp_path / "bgpcanary.db"))
    try:
        return conn.execute("SELECT pw_hash, must_change FROM users WHERE username='admin'").fetchone()
    finally:
        conn.close()


@pytest.mark.parametrize("value", [None, "", "0", "no"])
def test_the_log_shows_the_initial_password_by_default(tmp_path, capsys, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("BGPCANARY_HIDE_INITIAL_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("BGPCANARY_HIDE_INITIAL_PASSWORD", value)
    log, pw = start(tmp_path, capsys)
    assert f"password: {pw}" in log and str(tmp_path / "initial-admin-password") in log
    row = admin(tmp_path)
    assert auth.verify_password(pw, row["pw_hash"]) and row["must_change"] == 1


@pytest.mark.parametrize("value", ["1", "true", "YES", " on "])
def test_hidden_the_log_says_where_the_password_is_but_not_what(tmp_path, capsys, monkeypatch, value):
    monkeypatch.setenv("BGPCANARY_HIDE_INITIAL_PASSWORD", value)
    log, pw = start(tmp_path, capsys)
    assert pw and pw not in log
    assert "username: admin" in log and str(tmp_path / "initial-admin-password") in log
    assert "BGPCANARY_HIDE_INITIAL_PASSWORD=1" in log
    row = admin(tmp_path)   # the account, and the change forced at first sign-in, are the same either way
    assert auth.verify_password(pw, row["pw_hash"]) and row["must_change"] == 1


def test_later_starts_stay_quiet_and_the_file_goes_once_the_password_is_changed(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("BGPCANARY_HIDE_INITIAL_PASSWORD", raising=False)
    start(tmp_path, capsys)
    log, pw = start(tmp_path, capsys)
    assert "initial admin login" not in log and pw   # not signed in yet: the file stays
    conn = db.connect(str(tmp_path / "bgpcanary.db"))
    try:
        auth.set_user(conn, "admin", "a-new-password-123", must_change=0)
    finally:
        conn.close()
    start(tmp_path, capsys)
    assert not (tmp_path / "initial-admin-password").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_password_file_is_owner_only(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("BGPCANARY_HIDE_INITIAL_PASSWORD", "1")
    start(tmp_path, capsys)
    assert (tmp_path / "initial-admin-password").stat().st_mode & 0o777 == 0o600
