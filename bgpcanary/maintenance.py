"""Maintenance mode: an admin puts the canary into maintenance for a set time, at most a day, so planned work on the
network doesn't send alerts. It ends by itself when the time is up (it can't be left on by mistake), or earlier when
an admin ends it.

Meanwhile everything is watched and recorded as usual; only the alerts wait (Service._decide, alert_queue). When it
ends they're dealt with as the events stand then:
- an event that began during it and is still going sends its opening alert then (as it stands then);
- one that began and ended inside it sends nothing (it's on the Events page, marked);
- one alerted before it began that ended during it sends its recovery, and one that escalated during it, the
  escalation.
Alerts held this way say so in a "Maintenance" line.

The windows are kept in kv (the newest 50): the event page says when an event began during one."""
import time

from . import db

KV = "maintenance"     # [{"since", "until", "by", "note", "ended_by"?}], oldest first: the last one may be in force
KEEP = 50
MAX_MINUTES = 24 * 60
PRESETS = (15, 30, 60, 120, 240, 480)   # the start form's choices (minutes)
NOTE_MAX = 200


def windows(conn):
    """Every window kept, oldest first."""
    return [w for w in (db.kv_get(conn, KV) or []) if isinstance(w, dict) and w.get("since") and w.get("until")]


def current(conn, now=None):
    """The window in force: its dict with "left" (seconds), or None."""
    now = time.time() if now is None else now
    ws = windows(conn)
    if ws and ws[-1]["since"] <= now < ws[-1]["until"]:
        return dict(ws[-1], left=ws[-1]["until"] - now)
    return None


def active(conn, now=None):
    return current(conn, now) is not None


def covering(conn, ts):
    """The window `ts` falls in, or None."""
    return next((w for w in reversed(windows(conn)) if w["since"] <= ts < w["until"]), None)


def _minutes(minutes):
    try:
        m = int(minutes)
    except (TypeError, ValueError):
        raise ValueError("Give the time in whole minutes.") from None
    if not 1 <= m <= MAX_MINUTES:
        raise ValueError(f"Maintenance lasts 1 to {MAX_MINUTES} minutes (a day) at a time.")
    return m


def _save(conn, ws):
    db.kv_set(conn, KV, ws[-KEEP:])
    conn.commit()


def start(conn, minutes, by, note="", now=None):
    """Start maintenance for `minutes` from now (ValueError if out of range, or if it's already on: extend it
    instead). Returns the window."""
    now = time.time() if now is None else now
    m = _minutes(minutes)
    if active(conn, now):
        raise ValueError("Maintenance is already on: extend it or end it.")
    w = {"since": now, "until": now + m * 60, "by": by, "note": (note or "").strip()[:NOTE_MAX]}
    _save(conn, windows(conn) + [w])
    return w


def extend(conn, minutes, by, now=None):
    """Add `minutes` to the window in force, though it never runs more than a day past now. Returns the window."""
    now = time.time() if now is None else now
    m = _minutes(minutes)
    ws = windows(conn)
    if not ws or not ws[-1]["since"] <= now < ws[-1]["until"]:
        raise ValueError("Maintenance isn't on.")
    ws[-1]["until"] = min(ws[-1]["until"] + m * 60, now + MAX_MINUTES * 60)
    ws[-1]["extended_by"] = by
    _save(conn, ws)
    return ws[-1]


def end(conn, by, now=None):
    """End the window in force now. Returns it, or None if none was."""
    now = time.time() if now is None else now
    ws = windows(conn)
    if not ws or not ws[-1]["since"] <= now < ws[-1]["until"]:
        return None
    ws[-1]["until"] = now
    ws[-1]["ended_by"] = by
    _save(conn, ws)
    return ws[-1]


def describe(w, fmt=None):
    """"<start> to <end>, started by <user> (<note>)", for an alert's Maintenance line."""
    fmt = fmt or (lambda ts: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts)))   # (as the alerts' other times)
    s = f"{fmt(w['since'])} to {fmt(w['until'])}, started by {w.get('by') or '?'}"
    if w.get("note"):
        s += f" ({w['note']})"
    return s
