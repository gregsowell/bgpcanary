"""Sending alert emails (alerts._send_email) through mail servers of every kind, played by threads on this computer: what
gets through, "Don't verify the server's certificate", and errors that say what to change instead of smtplib's own
("Connection unexpectedly closed: timed out", "please run connect() first")."""
import datetime
import ipaddress
import socket
import ssl
import threading
import time
from types import SimpleNamespace

import pytest

from bgpcanary import alerts, config

SECRET = "not-a-real-password"


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """A server's side of TLS with a self-signed certificate for 127.0.0.1, as many internal mail servers have."""
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail.internal.example")])
    now, day = datetime.datetime.now(datetime.timezone.utc), datetime.timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - day).not_valid_after(now + 30 * day)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False).sign(key, hashes.SHA256()))
    pem = tmp_path_factory.mktemp("tls") / "server.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                    + cert.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    return ctx


class MailServer:
    """A mail server on 127.0.0.1. Its answers: `tls` "start" (encrypted from the first byte, like port 465), "offer"
    (STARTTLS, like 587) or None (a relay on port 25); `silent`: never says a word; `says`: other answers than the usual to
    some commands, after which it hangs up when the answer ends in "!"."""

    def __init__(self, ctx=None, tls=None, silent=False, says=None, auth=True):
        self.ctx, self.tls, self.silent, self.says, self.auth = ctx, tls, silent, says or {}, auth
        self.mail, self.encrypted, self.done = [], False, threading.Event()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.waiting = threading.Thread(target=self.listen, daemon=True)
        self.waiting.start()

    def listen(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def close(self):
        self.done.set()
        try:   # (on Linux, closing it isn't enough: while listen() waits for a connection, the port goes on answering)
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:   # (Windows and macOS have no shutdown for a listening socket, and need none)
            pass
        self.sock.close()
        self.waiting.join(5)

    def serve(self, conn):
        try:
            conn.settimeout(20)
            if self.silent:
                self.done.wait(20)
                return
            if self.tls == "start":
                conn, self.encrypted = self.ctx.wrap_socket(conn, server_side=True), True
            f = conn.makefile("rb")

            def answer(cmd, usual):
                text = self.says.get(cmd, usual)
                conn.sendall(text.rstrip("!").encode() + b"\r\n")
                if text.endswith("!"):
                    raise ConnectionAbortedError
            answer("greeting", "220 mail.internal.example ESMTP")
            while line := f.readline().decode(errors="replace").strip():
                cmd = line.split()[0].upper()
                if cmd == "EHLO":
                    ext = ["mail.internal.example"] + (["STARTTLS"] if self.tls == "offer" and not self.encrypted else []) + (
                        ["AUTH PLAIN LOGIN"] if self.auth else [])
                    conn.sendall("".join(f"250{' ' if x is ext[-1] else '-'}{x}\r\n" for x in ext).encode())
                elif cmd == "STARTTLS" and self.tls == "offer":
                    answer(cmd, "220 Ready to start TLS")
                    conn, self.encrypted = self.ctx.wrap_socket(conn, server_side=True), True
                    f = conn.makefile("rb")
                elif cmd == "AUTH":
                    answer(cmd, "235 2.7.0 Authentication successful")
                elif cmd == "RCPT":
                    answer(line.split(":")[1].strip(" <>"), self.says.get("RCPT", "250 2.1.5 OK"))
                elif cmd == "DATA":
                    answer(cmd, "354 End data with a dot")
                    body = b""
                    while not body.endswith(b"\r\n.\r\n"):
                        body += f.readline()
                    self.mail.append(body.decode())
                    answer("done", "250 2.0.0 OK queued")
                elif cmd == "QUIT":
                    answer(cmd, "221 2.0.0 Bye!")
                else:
                    answer(cmd, "250 OK" if cmd in ("MAIL", "HELO", "RSET", "NOOP") else "502 5.5.2 Command not recognized")
        except OSError:
            pass
        finally:
            conn.close()


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(alerts, "MAIL_TIMEOUT", 1)
    monkeypatch.setattr("smtplib.socket.getfqdn", lambda *_a: "canary.example.com")   # (slow on some computers)
    up = []

    def start(*a, **kw):
        up.append(MailServer(*a, **kw))
        return up[-1]
    yield start
    for s in up:
        s.close()


def settings(port, security="none", verify=True, login=False, to=("noc@example.com",), host="127.0.0.1"):
    return SimpleNamespace(email=SimpleNamespace(
        smtp_host=host, smtp_port=port, starttls=security == "starttls", ssl=security == "ssl", tls_verify=verify,
        username="canary" if login else "", password=SECRET if login else "", sender="canary@example.com", recipients=list(to)))


def send(*a, **kw):
    alerts._send_email(settings(*a, **kw), "Outage: 192.0.2.0/24", "It went away.")


def problem(*a, **kw):
    t = time.monotonic()
    with pytest.raises(alerts.MailError) as e:
        send(*a, **kw)
    assert time.monotonic() - t < 8 and SECRET not in str(e.value)
    return str(e.value)


# ------------------------------------------------------------------------------------------- what gets through
def test_a_relay_without_encryption(server):
    s = server()
    send(s.port)
    assert "Subject: Outage: 192.0.2.0/24" in s.mail[0] and "To: noc@example.com" in s.mail[0] and "It went away." in s.mail[0]


@pytest.mark.parametrize("tls_kind, security", [("offer", "starttls"), ("start", "ssl")])
def test_your_own_server_with_a_self_signed_certificate(server, tls, tls_kind, security):
    s = server(tls, tls=tls_kind)
    said = problem(s.port, security, login=True)
    assert f"127.0.0.1 port {s.port}: its certificate couldn't be verified (self" in said
    assert 'tick "Don\'t verify the server\'s certificate"' in said and not s.mail
    s.encrypted = False
    send(s.port, security, verify=False, login=True)
    assert len(s.mail) == 1 and s.encrypted   # (nothing checks who it is, but it's encrypted all the same)


def test_the_mail_is_sent_even_if_the_goodbye_fails(server):
    s = server(says={"QUIT": "!"})
    send(s.port)
    assert len(s.mail) == 1


def test_one_refused_recipient_doesnt_keep_it_from_the_others(server, caplog):
    s = server(says={"gone@example.com": "550 5.1.1 No such user"})
    send(s.port, to=("gone@example.com", "noc@example.com"))
    assert len(s.mail) == 1 and "refused 1 of 2 recipients: gone@example.com: 550 5.1.1 No such user" in caplog.text


# ------------------------------------------------------------------------------------------- what the errors say
@pytest.mark.parametrize("security", ["none", "starttls"])
def test_a_port_that_expects_encryption_from_the_start(server, tls, security):
    """The user's case: connected, and then neither side says anything ("Connection unexpectedly closed: timed out")."""
    said = problem(server(tls, tls="start").port, security)
    assert "but it sent no greeting within 1 seconds. If that port is encrypted from the start, choose SSL/TLS" in said


def test_port_465_says_it_outright():
    e = settings(465, "starttls", host="mail.example.com").email
    said = alerts.mail_problem(e, "greeting", TimeoutError("timed out"))
    assert said == ("Connected to mail.example.com port 465, but it sent no greeting within 30 seconds. Port 465 is encrypted from the "
                    "start: choose SSL/TLS as the security.")


@pytest.mark.parametrize("silent", [False, True])
def test_ssl_on_a_port_that_isnt(server, tls, silent):
    said = problem(server(tls, tls="offer", silent=silent).port, "ssl")
    assert "The encrypted connection to 127.0.0.1 port" in said and "for port 587 choose STARTTLS, and for a relay on port 25 None." in said


def test_a_silent_server_with_the_right_security(tls):
    said = alerts.mail_problem(settings(465, "ssl").email, "greeting", TimeoutError())
    assert "is holding this connection back: check that this server's IP address may send through it." in said


def test_starttls_on_a_relay_that_has_none(server):
    assert "doesn't offer STARTTLS. Choose None if it's an internal relay without encryption" in problem(server().port, "starttls")


def test_a_refused_login_is_quoted(server):
    """It hangs up right after, which is all that smtplib reports."""
    s = server(says={"AUTH": "535 5.7.8 Username and Password not accepted!"})
    said = problem(s.port, login=True)
    assert "refused the username or password" in said and "535 5.7.8 Username and Password not accepted" in said


def test_a_relay_that_takes_no_login(server):
    said = problem(server(auth=False).port, login=True)
    assert "doesn't take a login without encryption: choose STARTTLS or SSL/TLS. If it's a relay that needs none, leave the username" in said


def test_a_relay_that_doesnt_know_this_server(server):
    said = problem(server(says={"RCPT": "550 5.7.1 Relaying denied"}).port)
    assert "refused the recipients (noc@example.com: 550 5.7.1 Relaying denied). If it's your own relay, allow this server's IP" in said


def test_other_refusals_are_quoted(server):
    assert "turned this server away: 554 5.7.1 No service for you." in problem(server(says={"greeting": "554 5.7.1 No service for you!"}).port)
    assert "refused the From address canary@example.com: 553 5.7.1 Not yours." in problem(server(says={"MAIL": "553 5.7.1 Not yours"}).port)
    assert "refused the message: 552 5.3.4 Too big." in problem(server(says={"done": "552 5.3.4 Too big"}).port)


def test_nobody_there(server, monkeypatch):
    s = server()
    s.close()
    said = problem(s.port)
    assert "refused the connection" in said or "didn't answer within 1 seconds" in said   # (Windows takes its time to refuse)

    def unknown(*_a, **_k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    assert "The name mail.example.com couldn't be looked up." in problem(25, host="mail.example.com")


# ------------------------------------------------------------------------------------------- the setting
FORM = {"enabled": "1", "smtp_host": "mail.example.com", "smtp_port": "587", "security": "starttls", "sender": "canary@example.com",
        "recipients": "noc@example.com"}


@pytest.fixture
def kept(web):
    """The alert settings as they were, put back afterwards."""
    before = config.alert_settings_dict(web.cfg)
    yield
    web._save_alert_settings(before, "test", "put back")


def test_the_box_is_saved_shown_and_kept(web, admin_client, kept, caplog):
    caplog.set_level("INFO")
    box = lambda: admin_client.get("/settings/alerts").text.split('name="no_verify"')[1].split(">")[0]   # noqa: E731
    assert web.cfg.email.tls_verify and "checked" not in box()
    r = admin_client.post("/settings/alerts/email", data={**FORM, "no_verify": "1"}, follow_redirects=False)
    assert r.status_code == 303 and "err=1" not in r.headers["location"]
    assert web.cfg.email.tls_verify is False and "checked" in box()
    assert caplog.text.count("certificate not verified") == 1
    admin_client.post("/settings/alerts/general", data={"min_severity": "warning", "base_url": "https://canary.example.com"})
    assert web.cfg.email.tls_verify is False   # (saving something else on the page leaves it alone)
    admin_client.post("/settings/alerts/email", data=FORM)
    assert web.cfg.email.tls_verify is True and "checked" not in box() and caplog.text.count("certificate not verified") == 1


def test_the_test_button_shows_what_to_change(web, admin_client, server, tls, kept):
    s = server(tls, tls="offer")
    admin_client.post("/settings/alerts/email", data={**FORM, "smtp_host": "127.0.0.1", "smtp_port": str(s.port)})
    r = admin_client.post("/settings/alerts/test", data={"channel": "email"})
    assert r.status_code == 200 and "certificate couldn&#39;t be verified" in r.text.replace("'", "&#39;"), r.text[:500]


def test_settings_from_before_and_from_the_config_file(tmp_path):
    cfg = SimpleNamespace(email=None, webhooks=[], alert_kinds={}, alert_min_severity="", base_url="")
    old = {"email": {"enabled": True, "smtp_host": "mail.example.com", "smtp_port": 587, "starttls": True, "from": "a@example.com", "to": []}}
    config.apply_alert_settings(cfg, old)
    assert cfg.email.tls_verify is True   # (settings saved by an earlier version: checked, as they were)
    base = '[monitor]\nasn = 64500\nprefixes = ["192.0.2.0/24"]\n[web]\nsecret_key = "' + "t" * 64 + '"\n[alerts.email]\nenabled = true\n'
    for line, want in (("", True), ("tls_verify = true\n", True), ("tls_verify = false\n", False)):
        f = tmp_path / "config.toml"
        f.write_text(base + line)
        assert config._load(str(f)).email.tls_verify is want
