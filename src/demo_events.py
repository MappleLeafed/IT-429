"""
Demo event stream
=================
Turns the scenario server's HTTP traffic into protocol-level events --
"AvtA -> SS_j : MSG1 {MS1, MS2, T1}" -- so the console can animate the message
flow of the paper's Figs. 2-4 as it actually happens.

Nothing here takes part in the protocol. Events are derived after each request
has been handled (Flask after_request), plus two demo-only inputs:
  - device agents report their own outcomes (a local login refusal, the result
    of avatar authentication with a fingerprint of SK_ij -- never the key)
  - the attack harness labels its own traffic with the X-Demo-Actor header
"""
import collections
import itertools
import threading
import time

from flask import g, jsonify, request

from crypto_utils import h

ATTACKER = "Attacker"
SS = "SS"
LEDGER = "Ledger"

_lock = threading.Lock()
_events = collections.deque(maxlen=500)
_ids = itertools.count(1)
_devices = {}                 # profile -> {"addr", "avt", "logged_in", "at"}
_last_pair = {}               # avt -> peer avt from the latest interaction notification
_present = set()              # avatars currently rendered in the scene
_forged = set()               # avatars an attacker replaced with a deepfake

# Message type on the public channel -> (step title, fields as in the paper's Fig. 4)
CHANNEL_MESSAGES = {
    "request": ("1 · Interaction request", ["Img_j", "HID_i", "avt_i"]),
    "reply":   ("3 · Counterpart's capture", ["Img_i", "HID_j", "avt_j"]),
    "auth1":   ("4 · Prove first image", ["D5", "MS5", "T4"]),
    "auth2":   ("5 · Prove first image", ["D7", "MS6", "T5"]),
}


def emit(kind, phase, frm=None, to=None, title="", fields=None, ok=True, note=None, **extra):
    """Appends one event; returns it."""
    if frm == ATTACKER:
        phase = "V"          # everything the attacker sends belongs to the Section V story
    with _lock:
        event = {"id": next(_ids), "at": round(time.time(), 3), "kind": kind, "phase": phase,
                 "from": frm, "to": to, "title": title, "fields": fields or [], "ok": ok, "note": note}
        event.update(extra)
        _events.append(event)
        return event


def known_devices():
    """Device agents that announced themselves in the last few seconds: profile -> info."""
    now = time.time()
    with _lock:
        return {p: dict(d) for p, d in _devices.items() if now - d["at"] < 8}


def fingerprint(SK_ij):
    """Short public fingerprint of a shared key, so the console can show both sides agree."""
    return h("demo-fingerprint", SK_ij).hex()[:12]


def _actor(default):
    return request.headers.get("X-Demo-Actor") or default


def _error_of(resp):
    try:
        return (resp.get_json(silent=True) or {}).get("error") or f"HTTP {resp.status_code}"
    except Exception:                                           # noqa: BLE001
        return f"HTTP {resp.status_code}"


def install(app, load_db, find_record_by_avatar):
    """Attaches the event hooks and /api/demo/* endpoints to the scenario server app."""

    @app.after_request
    def _protocol_events(resp):
        path, method = request.path, request.method
        if not path.startswith("/api/") or resp.status_code == 204:
            return resp
        body = request.get_json(silent=True) or {}
        ok = resp.status_code < 400
        try:
            _derive(path, method, body, resp, ok, load_db, find_record_by_avatar)
        except Exception:                                       # noqa: BLE001
            pass    # the demo view must never break the protocol
        return resp

    @app.route("/api/demo/events", methods=["GET"])
    def demo_events():
        after = int(request.args.get("after", 0))
        with _lock:
            events = [e for e in _events if e["id"] > after]
            last = _events[-1]["id"] if _events else 0
        now = time.time()
        devices = {p: dict(d, online=now - d["at"] < 8) for p, d in _devices.items()}
        return jsonify({"events": events, "last": last, "devices": devices, "now": now})

    @app.route("/api/demo/report", methods=["POST"])
    def demo_report():
        """Device agents announce themselves and report outcomes the server cannot see."""
        body = request.get_json(silent=True) or {}
        profile = str(body.get("profile", "?"))
        with _lock:
            _devices[profile] = {"addr": body.get("addr"), "avt": body.get("avt"),
                                 "logged_in": bool(body.get("logged_in")), "at": time.time()}
        report = body.get("event")
        if report:
            avt = body.get("avt") or profile
            if report.get("type") == "local_refusal":
                emit("note", "IV-C", frm=avt, title="Refused on the device", ok=False,
                     note=report.get("reason"), detail="Nothing was sent to the server")
            elif report.get("type") == "interaction":
                emit("outcome", "IV-D", frm=avt, to=report.get("peer"), ok=bool(report.get("ok")),
                     title="Avatar authentication " + ("succeeded" if report.get("ok") else "failed"),
                     note=report.get("error"), role=report.get("role"),
                     fp=report.get("fp"), comp_ms=report.get("comp_ms"))
        return jsonify({"ok": True})


def _derive(path, method, body, resp, ok, load_db, find_record_by_avatar):
    if path == "/api/register" and method == "POST":
        avt = body.get("avt_i", "?")
        actor = _actor(avt)
        if not ok:
            emit("msg", "IV-B", actor, SS, "Registration request", ["HID_i", "PK_i", "avt_i"],
                 ok=False, note=_error_of(resp))
            return
        emit("msg", "IV-B", avt, SS, "Registration request", ["HID_i", "PK_i", "avt_i", "avatar"],
             note="secure channel")
        emit("note", "IV-B", SS, title="First image anchored",
             note="Img_i captured · FI_i = h(Img_i ‖ x3) kept on SS_j only")
        emit("msg", "IV-B", SS, LEDGER, "Anchor pseudo-identity", ["HID_i", "PK_i"])
        emit("msg", "IV-B", SS, avt, "K = ENC_PK_i(RID_i, D1)", ["K"])

    elif path == "/api/login" and method == "POST":
        if not ok:
            emit("msg", "IV-C", _actor("Unknown"), SS, "MSG1", ["MS1", "MS2", "T1"],
                 ok=False, note=_error_of(resp))
            return
        avt = getattr(g, "demo_avt", "?")
        emit("msg", "IV-C", avt, SS, "MSG1", ["MS1", "MS2", "T1"], note="no identifier on the wire")
        emit("note", "IV-C", SS, title="MS2 verified", note=f"identified {avt} · SK_Ui-SSj derived")
        emit("msg", "IV-C", SS, avt, "MSG2", ["MS3", "MS4", "T2"], note="user checks MS4 → mutual auth")

    elif path == "/api/interact/notify" and method == "POST":
        avt_i, avt_j = body.get("avt_i", "?"), body.get("avt_j", "?")
        if not ok:
            emit("msg", "IV-D", _actor(avt_i), SS, "2 · Notify", ["avt_i", "avt_j", "tag"],
                 ok=False, note=_error_of(resp))
            return
        with _lock:
            _last_pair[avt_i], _last_pair[avt_j] = avt_j, avt_i
        emit("msg", "IV-D", avt_i, SS, "2 · Notify", ["avt_i", "avt_j", "T", "tag"])
        emit("msg", "IV-D", SS, avt_j, "D3 = ENC(FI_i ‖ x3)", ["D3"], note=f"{avt_i}'s commitment, sealed for {avt_j}")
        emit("msg", "IV-D", SS, avt_i, "D4 = ENC(FI_j ‖ x3)", ["D4"], note=f"{avt_j}'s commitment, sealed for {avt_i}")

    elif path == "/api/channel/send" and method == "POST" and ok:
        title, fields = CHANNEL_MESSAGES.get(body.get("type"), (body.get("type", "?"), []))
        actor = request.headers.get("X-Demo-Actor")
        frm = actor or body.get("from", "?")
        emit("msg", "IV-D", frm, body.get("to", "?"), title, fields, via="public channel",
             note=f"posing as {body.get('from')}" if actor else None)

    elif path.startswith("/api/blockchain/") and method == "GET" and ok:
        HID = path.rsplit("/", 1)[-1]
        record = load_db().get(HID)
        owner = record["avt_i"] if record else "?"
        with _lock:
            requester = _last_pair.get(owner)
        emit("msg", "IV-D", LEDGER, requester, f"PK of {owner}", ["PK"], note="looked up by HID")

    elif path.startswith("/api/scene/") and method in ("PUT", "DELETE") and ok:
        avt = path.rsplit("/", 1)[-1]
        with _lock:
            if method == "DELETE":
                _present.discard(avt)
                title = "left the scene"
            elif avt in _forged:
                _forged.discard(avt)
                _present.add(avt)
                title = "genuine avatar restored"
            elif avt not in _present:
                _present.add(avt)
                title = "entered the scene"
            else:
                return
        emit("scene", "IV-D", avt, title=title)


def mark_forged(avt):
    """The attack harness swapped `avt` for a deepfake; its next render is a restore."""
    with _lock:
        _forged.add(avt)
