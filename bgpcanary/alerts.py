"""Email + webhook (Slack / Microsoft Teams / generic JSON) alerting."""
import asyncio
import hashlib
import html
import json
import logging
import re
import smtplib
import socket
import ssl
import time
from email.message import EmailMessage
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("bgpcanary.alerts")


class _MaskURLs(logging.Filter):
    """httpx logs every request with its full URL ("HTTP Request: POST <url> ..."), and a webhook's URL is its
    credential. Keep those library logs at WARNING whatever the entry point (service, CLI), and if someone turns
    them up anyway, mask the URLs in them."""

    def filter(self, record):
        try:
            record.msg, record.args = mask_urls(record.getMessage()), ()
        except Exception:
            pass
        return True


for _name in ("httpx", "httpcore"):
    _lib = logging.getLogger(_name)
    _lib.addFilter(_MaskURLs())
    if _lib.level < logging.WARNING:
        _lib.setLevel(logging.WARNING)

EMOJI = {"critical": ":red_circle:", "warning": ":large_orange_circle:", "info": ":information_source:",
         "resolved": ":large_green_circle:"}


_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def _mask_one(m):
    try:
        p = urlsplit(m.group(0))
        host = p.hostname or "?"
        return f"{p.scheme}://{'[' + host + ']' if ':' in host else host}/…"
    except ValueError:
        return "<URL>"


def mask_urls(text):
    """Keep only the scheme and host name of any URL in `text`: webhook URLs carry their secret in the path, and a
    URL can carry user:password@ too."""
    return _URL_RE.sub(_mask_one, str(text or ""))


def _scrub(msg, url):
    """Remove every secret-bearing piece of `url` from `msg`, in whatever form it appears: the whole URL, path,
    query, each path segment and query value, and any user:password."""
    if not url:
        return msg
    try:
        p = urlsplit(url)
        parts = [url, url.split("://", 1)[-1], p.path, p.query, p.password or "", p.username or "",
                 *p.path.split("/"), *(v for kv in p.query.split("&") for v in kv.split("=", 1))]
    except ValueError:
        parts = [url]
    for part in sorted({x for x in parts if len(x) >= 4}, key=len, reverse=True):
        msg = msg.replace(part, "…")
    return msg


def safe_error(e, url=""):
    """What went wrong with a webhook, for the alert log, the journal and the settings pages, without anything from
    its URL (the URL is the credential for Slack, Teams and most webhooks): an HTTP status, or the kind of failure
    with a scrubbed detail."""
    if isinstance(e, httpx.HTTPStatusError):
        return f"HTTP {e.response.status_code} {e.response.reason_phrase}".strip()
    kind = ("invalid webhook URL" if isinstance(e, (httpx.InvalidURL, httpx.UnsupportedProtocol)) else
            "timed out" if isinstance(e, httpx.TimeoutException) else
            "couldn't connect" if isinstance(e, httpx.ConnectError) else
            "connection failed" if isinstance(e, httpx.TransportError) else
            "request failed" if isinstance(e, httpx.HTTPError) else type(e).__name__)
    detail = mask_urls(_scrub(str(e), url)).strip()[:200]
    return f"{kind}: {detail}" if detail and detail.lower() != kind else kind


def _fmt_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)) if ts else "-"


def _dur(s):
    s = int(s)
    h, r = divmod(s, 3600)
    m, s = divmod(r, 60)
    return f"{h}h{m:02d}m" if h else f"{m}m{s:02d}s"


def build(cfg, ev, phase):
    """Return (subject, text, fields) for an event row + phase (open|close|escalate|test)."""
    link = f"{cfg.base_url.rstrip('/')}/events/{ev['id']}" if cfg.base_url and ev.get("id") else ""
    if ev.get("severity") == "info" and phase in ("open", "close"):
        # informational notices (e.g. transit filter check): calm wording, no alarm styling
        state = "FYI" if phase == "open" else "FYI · cleared"
        subject = f"[BGP FYI] {ev['title']}" if phase == "open" else f"[BGP FYI] Cleared: {ev['title']}"
    elif phase == "close":
        state = "RESOLVED"
        subject = f"[BGP RESOLVED] {ev['title']}"
    elif phase == "escalate":
        state = "ESCALATED"
        subject = f"[BGP {ev['severity'].upper()}] escalated: {ev['title']}"
    elif phase == "test":
        state = "TEST"
        subject = "[BGP TEST] bgpcanary test alert"
    else:
        state = ev["severity"].upper()
        subject = f"[BGP {state}] {ev['title']}"
    fields = [("Event", ev["kind"]), ("Prefix", ev.get("prefix") or "-"), ("Started", _fmt_ts(ev["start_ts"]))]
    if ev.get("end_ts"):
        fields.append(("Ended", _fmt_ts(ev["end_ts"])))
        fields.append(("Duration", _dur(ev["end_ts"] - ev["start_ts"])))
    if ev.get("min_visible") is not None and ev.get("baseline"):
        fields.append(("Min visibility", f"{ev['min_visible']}/{ev['baseline']:.0f} RIS peers "
                                         f"({100 * ev['min_visible'] / ev['baseline']:.0f}%)"))
    try:
        note = json.loads(ev.get("detail") or "{}").get("note")
    except (TypeError, ValueError):
        note = None
    if note:
        fields.append(("Details", note))
    extra = ev.get("extra") or {}
    for k, v in extra.items():
        fields.append((k, v))
    text = f"{state}: {ev['title']}\n" + "\n".join(f"{k}: {v}" for k, v in fields)
    if link:
        text += f"\n{link}"
    if known_link(ev, phase, link):
        text += f"\n{KNOWN_LABEL}: {known_link(ev, phase, link)}"
    return subject, text, fields, link, state


KNOWN_LABEL = "Known filter? Stop reporting it"


def known_link(ev, phase, link):
    """A transit filter notice's second link: its page's "a filter you know about?" panel, where an admin can stop it
    being reported (transit.py's known filters). Only a link to the page: mail scanners open the links in a message,
    so following one changes nothing."""
    return f"{link}#known-filter" if link and phase == "open" and ev.get("kind") == "transit_filter" else ""


SEV_COLOR = {"critical": "#c8262b", "warning": "#c77700", "info": "#3b6fd6", "resolved": "#1a8a4a"}


def _html(subject, fields, link, state, sev, images, known=""):
    """HTML body: header bar, details table, inline tree images (cid:), link (and a transit filter notice's
    known_link)."""
    e = lambda s: html.escape(str(s))
    color = SEV_COLOR.get(sev, "#3b6fd6")
    rows = "".join(f'<tr><td style="padding:4px 12px 4px 0;color:#5f6b7a;white-space:nowrap;vertical-align:top">{e(k)}'
                   f'</td><td style="padding:4px 0">{e(v)}</td></tr>' for k, v in fields)
    imgs = "".join(f'<p style="margin:18px 0 6px;font-weight:600">{e(cap)}</p>'
                   f'<img src="cid:{cid}" alt="{e(cap)}" style="max-width:100%;border:1px solid #e1e5ea;border-radius:6px">'
                   for cid, _png, cap in images)
    also = f'<a href="{e(known)}" style="margin-left:14px;color:{color}">{e(KNOWN_LABEL)}</a>' if known else ""
    btn = (f'<p style="margin-top:18px"><a href="{e(link)}" style="background:{color};color:#fff;padding:8px 14px;'
           f'border-radius:6px;text-decoration:none">Open in bgpcanary</a>{also}</p>') if link else ""
    return (f'<div style="font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;font-size:14px;color:#1b1f24;'
            f'max-width:1120px"><div style="border-left:6px solid {color};padding:6px 12px;margin-bottom:12px">'
            f'<div style="font-size:12px;font-weight:700;color:{color};letter-spacing:.04em">{e(state)}</div>'
            f'<div style="font-size:17px;font-weight:600">{e(subject)}</div></div>'
            f'<table style="border-collapse:collapse;font-size:14px">{rows}</table>{imgs}{btn}</div>')


class MailError(Exception):
    """Why an email wasn't sent, in words that say what to change (mail_problem)."""


class _Smtp(smtplib.SMTP):
    """smtplib's client, noting in `reached` how far it got with the mail server: "connect", "tls" (SSL/TLS only),
    "greeting", "starttls", "login", "send". What to change depends on that more than on the error itself.
    (_get_socket is how smtplib opens its connection, and what its own SMTP_SSL adds TLS in.)"""

    refused = None   # the server's answer to a login it didn't accept

    def __init__(self, reached, *a, **kw):
        self.reached = reached
        super().__init__(*a, **kw)

    def _get_socket(self, *a):
        sock = super()._get_socket(*a)
        self.reached.append("tls" if isinstance(self, smtplib.SMTP_SSL) else "greeting")
        return sock

    def auth(self, *a, **kw):
        try:
            return super().auth(*a, **kw)
        except smtplib.SMTPAuthenticationError as ex:
            self.refused = ex
            raise


class _SmtpTls(smtplib.SMTP_SSL, _Smtp):
    def __init__(self, reached, *a, **kw):
        self.reached = reached
        smtplib.SMTP_SSL.__init__(self, *a, **kw)

    def _get_socket(self, *a):
        sock = super()._get_socket(*a)
        self.reached.append("greeting")
        return sock


MAIL_TIMEOUT = 30   # seconds a mail server gets for each answer


def _reply(ex):
    """A mail server's own words: "550 5.7.1 Relaying denied"."""
    if isinstance(ex, smtplib.SMTPResponseException):
        said = ex.smtp_error.decode("utf-8", "replace") if isinstance(ex.smtp_error, bytes) else str(ex.smtp_error)
        text = f"{ex.smtp_code} {said}"
    else:
        text = str(ex) or type(ex).__name__
    text = " ".join(text.split())
    return text if len(text) <= 300 else text[:300] + "…"


def _timed_out(ex):
    """Whether waiting too long is behind an error (smtplib wraps it: "Connection unexpectedly closed: timed out")."""
    while ex is not None:
        if isinstance(ex, TimeoutError):
            return True
        ex = ex.__cause__ or ex.__context__
    return False


def mail_problem(e, at, ex):
    """What went wrong with an email and what to change, for the test button's message and the alert log. `e`: the
    email settings; `at`: how far it got (_Smtp); `ex`: the error."""
    where = f"{e.smtp_host} port {e.smtp_port}"
    if isinstance(ex, ssl.SSLCertVerificationError):
        why = ex.verify_message or _reply(ex)
        return (f"{where}: its certificate couldn't be verified ({why}). Use the name that's on the certificate as the SMTP "
                "server. If it's your own server with a self-signed certificate, tick \"Don't verify the server's "
                "certificate\".")
    if at == "connect":
        if isinstance(ex, socket.gaierror):
            return (f"The name {e.smtp_host} couldn't be looked up. Check its spelling and this server's DNS settings, or "
                    "use the mail server's IP address.")
        if _timed_out(ex):
            return (f"{where} didn't answer within {MAIL_TIMEOUT} seconds. Check the port, and that no firewall is in the "
                    "way (many providers block outgoing port 25).")
        if isinstance(ex, ConnectionRefusedError):
            return f"{where} refused the connection: no mail server is listening on that port, or a firewall turned it away."
        return f"Couldn't connect to {where}: {_reply(ex)}."
    if at == "tls":
        return (f"The encrypted connection to {where} couldn't be set up "
                f"({'no answer in time' if _timed_out(ex) else _reply(ex)}). SSL/TLS is for a port that's encrypted from the "
                "start, usually 465: for port 587 choose STARTTLS, and for a relay on port 25 None.")
    if at == "greeting":
        if isinstance(ex, smtplib.SMTPResponseException):
            return f"{where} turned this server away: {_reply(ex)}."
        what = (f"it sent no greeting within {MAIL_TIMEOUT} seconds" if _timed_out(ex)
                else "it closed the connection without a greeting")
        if e.smtp_port == 465 and not e.ssl:
            return f"Connected to {where}, but {what}. Port 465 is encrypted from the start: choose SSL/TLS as the security."
        held = ("mail server, or a firewall in front of it, is holding this connection back: check that this server's IP "
                "address may send through it.")
        return f"Connected to {where}, but {what}. " + (
            f"The {held}" if e.ssl else f"If that port is encrypted from the start, choose SSL/TLS as the security. If not, the {held}")
    if at == "starttls":
        if isinstance(ex, smtplib.SMTPNotSupportedError):
            return (f"{where} doesn't offer STARTTLS. Choose None if it's an internal relay without encryption, or SSL/TLS "
                    "with port 465.")
        return f"{where} offered STARTTLS, but the encryption couldn't be set up: {_reply(ex)}."
    if at == "login":
        if isinstance(ex, smtplib.SMTPAuthenticationError):
            return f"{where} refused the username or password: {_reply(ex)}."
        if isinstance(ex, smtplib.SMTPNotSupportedError):
            return (f"{where} doesn't take a login" + ("" if e.ssl or e.starttls else " without encryption: choose STARTTLS or SSL/TLS")
                    + ". If it's a relay that needs none, leave the username and password empty.")
        return f"{where} ended the login: {_reply(ex)}."
    if isinstance(ex, smtplib.SMTPRecipientsRefused):
        said = "; ".join(f"{to}: {_reply(smtplib.SMTPResponseException(*r))}" for to, r in list(ex.recipients.items())[:3])
        return f"{where} refused the recipients ({said}). If it's your own relay, allow this server's IP address on it."
    if isinstance(ex, smtplib.SMTPSenderRefused):
        return f"{where} refused the From address {e.sender}: {_reply(ex)}."
    if isinstance(ex, smtplib.SMTPDataError):
        return f"{where} refused the message: {_reply(ex)}."
    return f"{where} ended the connection while the message was being sent: {_reply(ex)}."


def _send_email(cfg, subject, text, html_body=None, images=()):
    e = cfg.email
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = e.sender
    msg["To"] = ", ".join(e.recipients)
    msg.set_content(text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
        part = msg.get_payload()[-1]
        for cid, png, cap in images:
            part.add_related(png, maintype="image", subtype="png", cid=f"<{cid}>", filename=f"{cid}.png")
    ctx = ssl.create_default_context()
    if not e.tls_verify:   # still encrypted, but with whoever answers
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    reached, s = ["connect"], None
    try:
        if e.ssl:
            s = _SmtpTls(reached, e.smtp_host, e.smtp_port, timeout=MAIL_TIMEOUT, context=ctx)
        else:
            s = _Smtp(reached, e.smtp_host, e.smtp_port, timeout=MAIL_TIMEOUT)
            if e.starttls:
                reached.append("starttls")
                s.starttls(context=ctx)
        if e.username:
            reached.append("login")
            s.login(e.username, e.password)
        reached.append("send")
        refused = s.send_message(msg)
        if refused:   # (it went to the others)
            log.warning("the mail server refused %d of %d recipients: %s", len(refused), len(e.recipients),
                        "; ".join(f"{to}: {_reply(smtplib.SMTPResponseException(*r))}" for to, r in refused.items()))
    except (OSError, smtplib.SMTPException) as ex:
        # (some servers hang up after refusing a login: smtplib then tries another kind of login, and all it reports is
        # that the connection was gone)
        why = s.refused if s is not None and reached[-1] == "login" and s.refused else ex
        raise MailError(mail_problem(e, reached[-1], why)) from ex
    finally:
        if s is not None:
            try:
                s.quit()
            except (OSError, smtplib.SMTPException):   # (it has sent the email or failed already: that's what counts)
                pass


def _slack_payload(ev, phase, subject, fields, link, state):
    if ev["severity"] == "info":
        sev = "info"   # informational: same calm icon whether opening or clearing
    else:
        sev = "resolved" if phase == "close" else ev["severity"]
    head = f"{EMOJI.get(sev, '')} *{state}* — {ev['title']}"
    body = "\n".join(f"*{k}:* {v}" for k, v in fields)
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": head}},
              {"type": "section", "text": {"type": "mrkdwn", "text": body}}]
    if link:
        known = known_link(ev, phase, link)
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"<{link}|Open in bgpcanary>"
                                                         + (f" · <{known}|{KNOWN_LABEL}>" if known else "")}]})
    return {"text": f"{state}: {ev['title']}", "blocks": blocks}


TEAMS_COLOR = {"critical": "Attention", "warning": "Warning", "info": "Accent", "resolved": "Good"}


def _teams_payload(ev, phase, subject, fields, link, state):
    """An Adaptive Card, as the Teams "Send webhook alerts to a channel" workflow expects."""
    if ev["severity"] == "info":
        sev = "info"
    else:
        sev = "resolved" if phase == "close" else ev["severity"]
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "msteams": {"width": "Full"},
        "body": [
            {"type": "TextBlock", "text": state, "weight": "Bolder", "size": "Small", "color": TEAMS_COLOR.get(sev, "Accent")},
            {"type": "TextBlock", "text": ev["title"], "weight": "Bolder", "size": "Medium", "wrap": True},
            {"type": "FactSet", "facts": [{"title": str(k), "value": str(v)} for k, v in fields]},
        ],
    }
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in bgpcanary", "url": link}]
        if known_link(ev, phase, link):
            card["actions"].append({"type": "Action.OpenUrl", "title": KNOWN_LABEL, "url": known_link(ev, phase, link)})
    return {"type": "message", "summary": subject,
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


class Sent(tuple):
    """One channel's result, (channel, ok, error), with `.key`: the channel's key (channel_key), which a retry goes
    by."""

    def __new__(cls, key, channel, ok, error):
        t = super().__new__(cls, (channel, ok, error))
        t.key = key
        return t


def channel_key(wh=None):
    """A channel's key: "email", or for a webhook "webhook#" and a digest of its URL. Unlike its place in the list
    ("webhook:<index>", the test buttons'), it stays the same when other webhooks are added or removed, and the URL
    (a webhook's credential) can't be read back from it."""
    if wh is None:
        return "email"
    return "webhook#" + hashlib.sha256(wh.url.encode()).hexdigest()[:16]


async def send(cfg, conn, ev, phase, only=None, images=(), keys=None):
    """Send an alert on all enabled channels (or just `only`: "email" or "webhook:<index>"; or just the enabled
    channels whose channel_key is in `keys`, for a retry).
    `ev` is a dict (event row); `images` = [(cid, png_bytes, caption)] embedded in the email.
    Returns list of (channel, ok, error): Sent, with each channel's key."""
    subject, text, fields, link, state = build(cfg, ev, phase)
    results = []
    if keys is not None:
        keys = set(keys)
    if (only == "email" or (only is None and cfg.email.enabled and (keys is None or "email" in keys))) \
            and cfg.email.recipients:
        sev = "resolved" if phase == "close" and ev.get("severity") != "info" else ev.get("severity", "info")
        body = _html(subject, fields, link, state, sev, images, known_link(ev, phase, link))
        if images:
            text += "\n\n(The HTML version of this email includes connectivity-tree images: " + \
                    ", ".join(cap for _cid, _png, cap in images) + ".)"
        try:
            await asyncio.to_thread(_send_email, cfg, subject, text, body, images)
            results.append(Sent("email", "email", True, None))
        except Exception as e:
            log.warning("email alert failed: %s", e)
            results.append(Sent("email", "email", False, str(e)))
    async with httpx.AsyncClient(timeout=20) as c:
        for i, wh in enumerate(cfg.webhooks):
            if only is not None and only != f"webhook:{i}":
                continue
            if only is None and (not wh.enabled or keys is not None and channel_key(wh) not in keys):
                continue
            name = f"webhook:{wh.name or wh.format}"
            key = channel_key(wh)
            try:
                if wh.format == "slack":
                    payload = _slack_payload(ev, phase, subject, fields, link, state)
                elif wh.format == "teams":
                    payload = _teams_payload(ev, phase, subject, fields, link, state)
                else:
                    payload = {"phase": phase, "state": state, "subject": subject, "text": text, "link": link,
                               "event": {k: ev.get(k) for k in ("id", "kind", "severity", "prefix", "start_ts",
                                                                 "end_ts", "title", "min_visible", "baseline")}}
                r = await c.post(wh.url, json=payload)
                r.raise_for_status()
                results.append(Sent(key, name, True, None))
            except Exception as e:
                # The URL is the secret (Slack / Teams paths, sig= tokens) and httpx puts it in its error text:
                # keep it out of the alert log (which viewers can read) and the journal.
                err = safe_error(e, wh.url)
                log.warning("%s alert failed: %s", name, err)
                results.append(Sent(key, name, False, err))
    if conn is not None:
        for ch, ok, err in results:
            conn.execute("INSERT INTO alert_log(ts,event_id,channel,ok,error) VALUES(?,?,?,?,?)",
                         (time.time(), ev.get("id"), ch, 1 if ok else 0, err))
        conn.commit()
    return results
