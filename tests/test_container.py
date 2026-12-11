"""The container's first start (bgpcanary/container.py): the initial admin account, its password file, and whether the
log shows that password (BGPCANARY_HIDE_INITIAL_PASSWORD); and a new version's first start: the database backed up
before anything else, or no start at all (unless BGPCANARY_SKIP_BACKUP)."""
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


# ------------------------------------------------------------------------------------- the backup before an update
def old_database(tmp_path, version="1.0.0"):
    """A data directory a previous version ran on: a database with something in it, and that version's marker."""
    path = str(tmp_path / "bgpcanary.db")
    db.init(path)
    conn = db.connect(path)
    db.kv_set(conn, "probe", "before the update")
    conn.commit()
    conn.close()
    (tmp_path / ".bgpcanary-version").write_text(version, encoding="utf-8")
    return path


def backups(tmp_path):
    d = tmp_path / "backups"
    return sorted(p.name for p in d.iterdir() if p.suffix == ".db") if d.exists() else []


def test_a_new_version_backs_the_database_up_first(tmp_path, monkeypatch):
    monkeypatch.delenv("BGPCANARY_SKIP_BACKUP", raising=False)
    path = old_database(tmp_path)
    container.backup_before_upgrade(path)
    names = backups(tmp_path)
    assert len(names) == 1 and names[0].startswith(f"before-{container.__version__}-")
    conn = db.connect(str(tmp_path / "backups" / names[0]))
    assert db.kv_get(conn, "probe") == "before the update"
    conn.close()
    assert (tmp_path / ".bgpcanary-version").read_text(encoding="utf-8").strip() == container.__version__
    container.backup_before_upgrade(path)   # the same version again: no second copy
    assert backups(tmp_path) == names


def failing_backup(monkeypatch):
    real = container.sqlite3.connect

    def connect(target, *a, **k):
        if str(target).endswith(".part"):
            raise OSError("No space left on device")
        return real(target, *a, **k)
    monkeypatch.setattr(container.sqlite3, "connect", connect)


def test_a_failed_backup_stops_the_start_and_changes_nothing(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("BGPCANARY_SKIP_BACKUP", raising=False)
    path = old_database(tmp_path)
    failing_backup(monkeypatch)
    with pytest.raises(SystemExit) as ex:
        container.backup_before_upgrade(path)
    assert ex.value.code == 1
    assert "No space left on device" in caplog.text and "BGPCANARY_SKIP_BACKUP=1" in caplog.text
    assert (tmp_path / ".bgpcanary-version").read_text(encoding="utf-8") == "1.0.0"   # the next start tries again
    assert backups(tmp_path) == [] and not any(p.name.endswith(".part") for p in (tmp_path / "backups").iterdir())


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_skip_backup_starts_without_one_and_says_so(tmp_path, monkeypatch, caplog, value):
    monkeypatch.setenv("BGPCANARY_SKIP_BACKUP", value)
    path = old_database(tmp_path)
    failing_backup(monkeypatch)
    container.backup_before_upgrade(path)   # no SystemExit
    assert "Starting without a backup" in caplog.text
    assert (tmp_path / ".bgpcanary-version").read_text(encoding="utf-8").strip() == container.__version__
    assert backups(tmp_path) == []


def test_a_fresh_install_has_nothing_to_back_up(tmp_path, monkeypatch):
    monkeypatch.delenv("BGPCANARY_SKIP_BACKUP", raising=False)
    container.backup_before_upgrade(str(tmp_path / "bgpcanary.db"))   # no database yet
    assert backups(tmp_path) == []
    assert (tmp_path / ".bgpcanary-version").read_text(encoding="utf-8").strip() == container.__version__
