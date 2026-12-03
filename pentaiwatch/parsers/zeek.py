"""Zeek ASCII/JSON log reader with explicit stream classification."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

from ..errors import MissingField
from ..schema import START_NONE, START_ZEEK_TS, Flow, ParseStats, ThreatEvent, WebHit, ZeekEvent
from ._util import clean_ip, clean_port, clean_ports, clean_proto, count, open_text, parse_ts, text, to_int

ESTABLISHED_STATES = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}
# REJ: the responder answered the SYN with a reset. Usually the host itself refused (closed port or
# host firewall), so it is recorded as "reject", not as a network firewall "deny". RSTOS0/RSTRH are
# aborted handshakes and count as plain attempts.
REJECTED_STATES = {"REJ"}
# Zeek's own bookkeeping logs say nothing about the network; they are skipped. capture_loss is
# kept as a data-quality signal (see capture_loss_pct in the results), not counted as activity.
BOOKKEEPING_STREAMS = {"loaded_scripts", "packet_filter", "stats", "reporter", "telemetry", "print",
                       "broker", "cluster", "config"}
_LOSS_MSG = re.compile(r"loss rate above ([0-9.]+)%")


def stream_from_name(path: str) -> str:
    """Use the upload-safe basename; never infer a stream from shared ID fields."""
    name = os.path.basename(path)
    name = re.sub(r"^\d+_", "", name)
    name = re.sub(r"\.(?:log|json)(?:\.gz)?$", "", name, flags=re.I)
    name = re.sub(r"\.\d{4}-\d{2}-\d{2}(?:[-_T].*)?$", "", name)
    return name or "unknown"


def _two_way(rec: dict, state: str, proto: str) -> bool:
    """Both sides sent packets in a session Zeek did not see start (a capture that began
    mid-stream, OTH) or saw only part of (SH/SHR): an ACK or data from each side in the history.
    For UDP/ICMP, packets in both directions (a ping that was answered). Completed handshakes are
    covered by ESTABLISHED_STATES."""
    if proto == "tcp":
        hist = str(rec.get("history") or "").replace("^", "")
        return (state in ("OTH", "SH", "SHR") and any(c in hist for c in "AD")
                and any(c in hist for c in "ad"))
    return count(rec.get("orig_pkts")) > 0 and count(rec.get("resp_pkts")) > 0


def _to_flow(rec: dict, stats: ParseStats) -> Flow | None:
    if not any(k in rec for k in ("conn_state", "orig_bytes", "resp_bytes", "history", "duration")):
        stats.drop("conn record missing connection fields")
        return None
    if "conn_state" not in rec:
        # The detection reads every session's outcome from conn_state; without it nothing can be
        # scored, so the run stops instead of quietly reporting no activity.
        raise MissingField("Zeek conn records have no conn_state field. The detection reads each "
                           "session's outcome (failed or completed) from it; export conn.log with "
                           "conn_state included.")
    src, dst = clean_ip(rec.get("id.orig_h")), clean_ip(rec.get("id.resp_h"))
    if not src or not dst:
        stats.drop("missing or invalid IP")
        return None
    state = text(rec.get("conn_state")).upper()
    # Filebeat drops orig_bytes/resp_bytes; fall back to the IP-level counts only when absent.
    b_out = count(rec["orig_bytes"] if "orig_bytes" in rec else rec.get("orig_ip_bytes"))
    b_in = count(rec["resp_bytes"] if "resp_bytes" in rec else rec.get("resp_ip_bytes"))
    ts = parse_ts(rec.get("ts"))
    if ts is None:
        stats.note("some rows had no parseable timestamp (kept, untimed)")
    proto = clean_proto(rec.get("proto"))
    src_port, dst_port = clean_ports(proto, rec.get("id.orig_p"), rec.get("id.resp_p"))
    return Flow(
        ts=ts, src_ip=src, dst_ip=dst, src_port=src_port, dst_port=dst_port, proto=proto,
        action="reject" if state in REJECTED_STATES else "allow",
        established=(state in ESTABLISHED_STATES or (b_out > 0 and b_in > 0)
                     or _two_way(rec, state, proto)),
        bytes_out=b_out, bytes_in=b_in, app=text(rec.get("service")),
        # Kept for the detector: the raw connection state, packets back from the responder, and
        # the fact that Zeek's ts is always the session START (conn.log is written at close).
        state=state, pkts_in=to_int(rec.get("resp_pkts")) if "resp_pkts" in rec else None,
        start_method=START_ZEEK_TS if ts is not None else START_NONE,
    )


def _notice(rec: dict, stats: ParseStats) -> ThreatEvent | ZeekEvent | None:
    src, dst = clean_ip(rec.get("src") or rec.get("id.orig_h")), clean_ip(rec.get("dst") or rec.get("id.resp_h"))
    if not src or not dst:
        loss = _LOSS_MSG.search(str(rec.get("msg") or ""))
        if str(rec.get("note") or "").startswith("CaptureLoss::") and loss:
            # The sensor dropped packets: kept as a data-quality signal, not an alert about a host.
            return ZeekEvent(ts=parse_ts(rec.get("ts")), stream="capture_loss", uid="", src_ip=None,
                             dst_ip=None, fields={"percent_lost": float(loss[1]), "note": rec.get("note")})
        stats.drop("notice without source/destination IP")
        return None
    actions = rec.get("actions") or ""
    actions = ",".join(map(text, actions)) if isinstance(actions, list) else text(actions)
    return ThreatEvent(ts=parse_ts(rec.get("ts")), src_ip=src, dst_ip=dst,
                       dst_port=clean_port(rec.get("p") or rec.get("id.resp_p")),
                       name=" - ".join(text(x) for x in (rec.get("note"), rec.get("msg")) if x) or "Zeek notice",
                       action="block" if "DROP" in actions.upper() else "alert")


def _brimcap_alert(rec: dict, stats: ParseStats) -> ThreatEvent | None:
    src, dst = clean_ip(rec.get("src_ip")), clean_ip(rec.get("dest_ip"))
    if not src or not dst:
        stats.drop("alert without source/destination IP")
        return None
    return ThreatEvent(ts=parse_ts(rec.get("ts") or rec.get("timestamp")), src_ip=src, dst_ip=dst,
                       dst_port=clean_port(rec.get("dest_port")),
                       name=text(rec.get("alert.signature")) or "Suricata alert",
                       severity=str(rec.get("alert.severity") or ""),
                       action="block" if rec.get("alert.action") == "blocked" else "alert")


def _event(rec: dict, stream: str) -> ZeekEvent:
    return ZeekEvent(ts=parse_ts(rec.get("ts")), stream=stream, uid=str(rec.get("uid") or ""),
                     src_ip=clean_ip(rec.get("id.orig_h") or rec.get("src")),
                     dst_ip=clean_ip(rec.get("id.resp_h") or rec.get("dst")), fields=rec)


# The streams checked against the ``web`` settings, and the field of each that holds a name.
WEB_NAME_FIELD = {"http": "host", "dns": "query", "ssl": "server_name"}
MAX_WEB_TEXT = 300               # a user agent or a name is cut to this many characters


@dataclass
class ZeekOptions:
    """What the http, dns and ssl records are checked for: the ``web`` settings and the ``recon``
    settings, each None when its check is off."""
    web: object = None
    recon: object = None


def web_matcher(web, recon=None):
    """(user-agent patterns, names, recon files) from the ``web`` and ``recon`` settings, lower-cased
    once per file: [(pattern, tool)], [(name, kind of name)] and {path: kind of file}, or None for
    the recon files when the recon check is off."""
    agents = ([(p.lower(), tool) for tool, pats in web.user_agents.items() for p in pats if p.strip()]
              if web is not None else [])
    names = ([(n.lower().strip("."), label) for label, items in web.names.items() for n in items if n.strip(".")]
             if web is not None else [])
    files = ({p.lower().rstrip("/") or "/": label for label, paths in recon.recon_files.items() for p in paths}
             if recon is not None else None)
    oob = ([(n.lower().strip("."), label) for label, items in recon.oob_names.items() for n in items if n.strip(".")]
           if recon is not None else [])
    return agents, names, files, oob


def _either_check(matcher) -> str:
    agents, names, files, _ = matcher
    parts = (["agentic tools' user agents and watched names (the web settings)"] if agents or names else []) + (
        ["recon (the recon settings)"] if files is not None else [])
    return " and ".join(parts) or "nothing"


def client_name(user_agent: str) -> str:
    """The client a user agent names first: the text before its first "/" or space, such as
    Go-http-client, python-requests, curl or Mozilla. '(none)' when it is empty."""
    head = re.split(r"[/ ]", user_agent.strip(), maxsplit=1)[0] if user_agent.strip() else ""
    return head[:40] or "(none)"


def _recon_hits(rec: dict, src: str, dst: str, files: dict):
    """The recon WebHits of one http record (``recon`` settings): every request counted, with a
    404 told apart (kind "request"); a request for a recon file (kind "recon_file"); a GET of the
    front page, by the client its user agent names (kind "front_page")."""
    ts, port = parse_ts(rec.get("ts")), clean_port(rec.get("id.resp_p"))
    if ts is None:
        return
    status = to_int(rec.get("status_code"))
    yield WebHit(ts=ts, kind="request", label="404" if status == 404 else "", stream="http", src_ip=src,
                 dst_ip=dst, dst_port=port, text="")
    path = text(rec.get("uri")).split("?", 1)[0].split("#", 1)[0].lower()
    path = path.rstrip("/") or ("/" if path else "")
    label = files.get(path)
    if label:
        yield WebHit(ts=ts, kind="recon_file", label=label, stream="http", src_ip=src, dst_ip=dst, dst_port=port,
                     text=path[:MAX_WEB_TEXT])
    if path == "/" and text(rec.get("method")).upper() == "GET":
        yield WebHit(ts=ts, kind="front_page", label=client_name(text(rec.get("user_agent"))), stream="http",
                     src_ip=src, dst_ip=dst, dst_port=port, text="")


def _asked_name(rec: dict, stream: str) -> str:
    """The name a dns query, an http Host or an ssl server name asked for, lower case, no final dot."""
    name = text(rec.get(WEB_NAME_FIELD[stream])).lower().strip(".")
    if stream == "http":
        name = name.rsplit(":", 1)[0] if name.count(":") == 1 else name     # Host: name:port
    return name


def _srv_service(query: str) -> str:
    """The service an SRV query asks for: its first two labels when both start with "_", such as
    _ldap._tcp for _ldap._tcp.dc._msdcs.example.com. '' when it is not that shape."""
    parts = query.lower().strip(".").split(".")
    return ".".join(parts[:2])[:60] if len(parts) >= 3 and parts[0].startswith("_") and parts[1].startswith("_") else ""


def _web_hits(rec: dict, stream: str, matcher, stats: ParseStats):
    """The WebHits of one http, dns or ssl record: at most one per kind. A user agent matches when it
    contains a pattern, ignoring case. A name matches when it is a listed name or ends with "." and
    a listed name (api.x.ai matches api.x.ai, not max.ai)."""
    stats.web_rows[stream] += 1
    agents, names, files, oob = matcher
    src, dst = clean_ip(rec.get("id.orig_h")), clean_ip(rec.get("id.resp_h"))
    if not src or not dst:
        return
    if stream == "http" and files is not None:
        yield from _recon_hits(rec, src, dst, files)
    if stream == "dns" and files is not None and text(rec.get("qtype_name")).upper() == "SRV":
        service = _srv_service(text(rec.get("query")))
        if service:
            yield WebHit(ts=parse_ts(rec.get("ts")), kind="srv", label=service, stream=stream, src_ip=src, dst_ip=dst,
                         dst_port=clean_port(rec.get("id.resp_p")), text="")
    if oob:
        asked = _asked_name(rec, stream)
        label = next((label for n, label in oob if asked == n or asked.endswith("." + n)), None) if asked else None
        if label:
            yield WebHit(ts=parse_ts(rec.get("ts")), kind="oob", label=label, stream=stream, src_ip=src, dst_ip=dst,
                         dst_port=clean_port(rec.get("id.resp_p")), text=asked[:MAX_WEB_TEXT])
    ts, port = None, None
    if stream == "http" and agents:
        ua = text(rec.get("user_agent"))
        low = ua.lower()
        tool = next((tool for pat, tool in agents if pat in low), None) if low else None
        if tool:
            ts, port = parse_ts(rec.get("ts")), clean_port(rec.get("id.resp_p"))
            yield WebHit(ts=ts, kind="agent", label=tool, stream=stream, src_ip=src, dst_ip=dst, dst_port=port,
                         text=ua[:MAX_WEB_TEXT])
    name = _asked_name(rec, stream)
    label = next((label for n, label in names if name == n or name.endswith("." + n)), None) if name else None
    if label:
        yield WebHit(ts=ts or parse_ts(rec.get("ts")), kind="name", label=label, stream=stream, src_ip=src,
                     dst_ip=dst, dst_port=port if port is not None else clean_port(rec.get("id.resp_p")),
                     text=name[:MAX_WEB_TEXT])


NO_FIELDS = ("no #fields header line above the row: Zeek's TSV rows cannot be read without the # lines "
             "at the top of the log (were they cut off, or is this a part of a larger log?)")
NO_FIELDS_SPLIT = ("the #fields line is not separated by the #separator character (tabs turned into "
                   "spaces by an editor or a copy and paste?)")


def _decode_separator(value: str) -> str:
    try:
        return value.encode("utf-8").decode("unicode_escape")
    except UnicodeError:
        return value


def _typed_value(value: str, kind: str, set_sep: str, empty: str, unset: str):
    if value == unset:
        return None
    if kind.startswith(("set[", "vector[")):
        if value == empty:
            return []
        inner = kind[kind.find("[") + 1:-1]
        return [_typed_value(v, inner, set_sep, empty, unset) for v in value.split(set_sep)]
    if value == empty:
        return ""
    try:
        if kind in ("count", "int", "port"):
            return int(value)
        if kind in ("double", "time", "interval"):
            return float(value)
        if kind == "bool":
            return value in ("T", "true")
    except ValueError:
        pass
    return value


def _flatten(rec: dict) -> dict:
    """Zui/Brim exports nest connection IDs ({"id": {"orig_h": ...}}); Zeek writes "id.orig_h"."""
    if not any(isinstance(v, dict) for v in rec.values()):
        return rec
    out = {}
    for k, v in rec.items():
        if isinstance(v, dict):
            for k2, v2 in _flatten(v).items():
                out[f"{k}.{k2}"] = v2
        else:
            out[k] = v
    return out


def _json_array(fh, chunk: int = 1 << 20):
    """Stream the objects of one JSON array (a Zui/Brim export) without loading the whole file."""
    dec, buf, pos = json.JSONDecoder(), fh.read(chunk), 0
    pos = buf.index("[") + 1
    while True:
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) and buf[pos] == "]":
                return
            try:
                obj, end = dec.raw_decode(buf, pos)
                break
            except json.JSONDecodeError:
                more = fh.read(chunk)
                if not more:
                    if buf[pos:].strip():
                        raise
                    return
                buf, pos = buf[pos:] + more, 0
        yield obj
        pos = end
        if pos > chunk:
            buf, pos = buf[pos:], 0


def parse(path: str, stats: ParseStats, web=None):
    """Yield Flow, ThreatEvent, WebHit and ZeekEvent records one at a time. ``web``: the ``web``
    settings; when given, http, dns and ssl records are checked against them and only the matches
    are yielded (as WebHits)."""
    sep, fields, types, stream = "\t", None, None, stream_from_name(path)
    if isinstance(web, ZeekOptions):
        matcher = web_matcher(web.web, web.recon) if web.web is not None or web.recon is not None else None
    else:
        matcher = web_matcher(web) if web is not None else None
    set_sep, empty, unset = ",", "(empty)", "-"
    generic_streams: set[str] = set()
    with open_text(path) as fh:
        is_array = fh.read(64).lstrip().startswith("[")
    fields_unsplit = False                   # a #fields line without the separator in it
    with open_text(path) as fh:
        for n, line in enumerate(_json_array(fh) if is_array else fh, 1):
            stats.line = 0 if is_array else n
            if isinstance(line, dict):       # one record of a Zui/Brim JSON export
                stats.read += 1
                rec = _flatten(line)
                row_stream = str(rec.get("_path") or stream)
            elif not isinstance(line, str):
                stats.read += 1
                stats.drop("malformed JSON")
                continue
            else:
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                if line.startswith("#"):
                    if line.startswith("#separator "):
                        sep = _decode_separator(line.split(" ", 1)[1]) or sep     # an empty one is unusable
                    elif line.startswith("#fields") and sep not in line:
                        fields_unsplit = True
                    elif sep in line:
                        key, value = line.split(sep, 1)
                        if key == "#fields":
                            fields = value.split(sep)
                        elif key == "#types":
                            types = value.split(sep)
                        elif key == "#path":
                            stream = value.strip()
                        elif key == "#set_separator":
                            set_sep = value
                        elif key == "#empty_field":
                            empty = value
                        elif key == "#unset_field":
                            unset = value
                    continue
                stats.read += 1
                if line.lstrip().startswith("{"):
                    try:
                        rec = json.loads(line)
                        if not isinstance(rec, dict):
                            raise ValueError
                    except (json.JSONDecodeError, ValueError):
                        stats.drop("not a valid JSON record (cut short, or two records on one line?)")
                        continue
                    rec = _flatten(rec)
                    row_stream = str(rec.get("_path") or stream)
                else:
                    if fields is None:
                        stats.drop(NO_FIELDS_SPLIT if fields_unsplit else NO_FIELDS)
                        continue
                    vals = line.split(sep)
                    if len(vals) != len(fields):
                        stats.drop(f"row has {'more' if len(vals) > len(fields) else 'fewer'} columns than "
                                   f"the {len(fields)} the #fields line names (cut short, or edited?)")
                        continue
                    row_types = types if types and len(types) == len(fields) else ["string"] * len(fields)
                    rec = {k: _typed_value(v, kind, set_sep, empty, unset)
                           for k, v, kind in zip(fields, vals, row_types)}
                    row_stream = stream
            if row_stream in BOOKKEEPING_STREAMS:
                stats.drop("Zeek bookkeeping log, not network activity")
                continue
            if matcher is not None and row_stream in WEB_NAME_FIELD:
                yield from _web_hits(rec, row_stream, matcher, stats)
                continue
            if row_stream == "conn":
                item = _to_flow(rec, stats)
            elif row_stream == "notice":
                item = _notice(rec, stats)
            elif row_stream == "alert" and rec.get("event_type") == "alert":
                item = _brimcap_alert(rec, stats)    # Suricata alert inside a Zui/Brim export
            else:
                item = _event(rec, row_stream)
                generic_streams.add(row_stream)
            if item is not None:
                yield item
    if stats.web_rows:
        what = _either_check(matcher)
        hourly = " (for recon, counts per hour)" if matcher[2] is not None else ""
        stats.note(f"checked for {what}, and only matching records kept{hourly}: "
                   + ", ".join(f"{n:,} {name} records" for name, n in sorted(stats.web_rows.items())))
    if generic_streams:
        stats.note("only conn sessions are used; other Zeek streams ("
                   + ", ".join(sorted(generic_streams)[:6]) + ") are read and set aside")
