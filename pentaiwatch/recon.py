"""The starting phase of an engagement: recon that the agentic pentest tools do before (or instead
of) a sweep big enough to score.

What each sign looks for was read from the tools' own published source and documentation (ARTEX,
artex-global, Strix and Decepticon; METHODS.md names the files and the dates they were read). Nothing
was run and nothing was copied from them: the checks are written here from the behaviour described.

Every sign here is recon SEEN, not an attack: a person running the same command looks the same. A
sign never flags a source and never turns a lead into a flag. The Recon section lists them so an
analyst sees the opening moves early, beside whatever the rest of the report found for the source.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .config import Config
from .netmap import NetMap

MAX_RECON_SOURCES = 100          # sources listed in the Recon section (the most hosts first)
MAX_RECON_HOSTS = 10             # hosts named per sign

# The kinds of sign, in the order the report lists them.
STARTER_PORTS = "starter_ports"
RECON_FILES = "recon_files"
CONTENT_DISCOVERY = "content_discovery"
FRONT_PAGES = "front_pages"
SRV_SWEEP = "srv_sweep"
OOB = "oob_callback"
SIGN_TEXT = {
    STARTER_PORTS: "Opened with a tool's starter port set",
    FRONT_PAGES: "Read the front page of many hosts",
    RECON_FILES: "Fetched the files web recon reads first",
    CONTENT_DISCOVERY: "Guessed paths (content discovery)",
    SRV_SWEEP: "Asked for many SRV services",
    OOB: "Called an out-of-band test service",
}


@dataclass
class ReconSign:
    """One kind of recon one address showed."""
    kind: str                    # a key of SIGN_TEXT
    label: str                   # which variant: for starter ports, the set's name
    detail: str                  # one line saying what was seen
    hosts: list[str]             # where, most activity first (capped)
    hosts_total: int
    events: int                  # sessions or records behind it
    first: str
    last: str


@dataclass
class ReconSource:
    """An address and the recon signs it showed. ``internal`` is True for one of your hosts (a sign
    seen from inside: the tool runs there, or the host answered a tool's test)."""
    source: str
    internal: bool
    network: str
    signs: list[ReconSign] = field(default_factory=list)
    first: str = ""
    last: str = ""
    also: str = ""               # what else the source is in this report: "finding", "lead", "published address"


def iso(ts: datetime | None) -> str:
    return ts.replace(tzinfo=None).isoformat(timespec="seconds") + "Z" if ts is not None else ""


def starter_ports(con, cfg: Config) -> list[tuple[str, ReconSign]]:
    """(source, sign) for each outside source whose opening move on one or more of your hosts tried a
    starter port set: within ``recon.opener_seconds`` of its first session to the host, it tried every
    TCP port of the set and at most ``recon.max_extra_ports`` others. Where several sets match one
    host, only the largest is named (a set inside another adds nothing). Reads pw_sessions."""
    r = cfg.recon
    sets = {label: sorted(set(ports)) for label, ports in r.starter_sets.items() if ports}
    if not sets:
        return []
    openers = con.execute("""
        WITH firsts AS (
            SELECT src_ip, dst_ip, min(start_ts) AS t0 FROM pw_sessions GROUP BY ALL)
        SELECT s.src_ip, s.dst_ip, list(DISTINCT s.dst_port ORDER BY s.dst_port), count(*), min(s.start_ts),
               max(s.start_ts)
        FROM pw_sessions s JOIN firsts f USING (src_ip, dst_ip)
        WHERE s.proto = 'tcp' AND s.dst_port IS NOT NULL
          AND epoch(s.start_ts) - epoch(f.t0) <= $window
        GROUP BY ALL
        HAVING count(DISTINCT s.dst_port) BETWEEN $smallest AND $largest""",
                          {"window": float(r.opener_seconds), "smallest": min(len(p) for p in sets.values()),
                           "largest": max(len(p) for p in sets.values()) + int(r.max_extra_ports)}).fetchall()
    found: dict[tuple[str, str], dict] = {}
    for src, dst, ports, n, first, last in openers:
        tried = set(ports)
        hits = [label for label, want in sets.items()
                if tried >= set(want) and len(tried) - len(want) <= r.max_extra_ports]
        hits = [h for h in hits if not any(set(sets[h]) < set(sets[o]) for o in hits if o != h)]
        for label in hits:
            g = found.setdefault((src, label), {"hosts": {}, "n": 0, "first": first, "last": last, "extra": set()})
            g["hosts"][dst] = g["hosts"].get(dst, 0) + int(n)
            g["n"] += int(n)
            g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
            g["extra"] |= tried - set(sets[label])
    out = []
    for (src, label), g in found.items():
        hosts = [h for h, _ in sorted(g["hosts"].items(), key=lambda kv: (-kv[1], kv[0]))]
        extra = f", plus {', '.join(str(p) for p in sorted(g['extra']))}" if g["extra"] else ""
        detail = (f"tried TCP {', '.join(str(p) for p in sets[label])}{extra} within "
                  f"{r.opener_seconds:g} seconds of first reaching {'a host' if len(hosts) == 1 else 'each host'}")
        out.append((src, ReconSign(kind=STARTER_PORTS, label=label, detail=detail, hosts=hosts[:MAX_RECON_HOSTS],
                                   hosts_total=len(hosts), events=g["n"], first=iso(g["first"]), last=iso(g["last"]))))
    return out


def _web_ok(con) -> bool:
    return bool(con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'web_hits'")
                .fetchone()[0])


def _inbound(src: str, dst: str, is_internal, allowed) -> bool:
    """An outside source, not allowlisted, to one of your hosts."""
    return not is_internal(src) and is_internal(dst) and allowed.label(src) is None


def _sign(kind: str, label: str, detail: str, hosts: dict[str, int], n: int, first, last) -> ReconSign:
    ranked = [h for h, _ in sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return ReconSign(kind=kind, label=label, detail=detail, hosts=ranked[:MAX_RECON_HOSTS], hosts_total=len(ranked),
                     events=int(n), first=iso(first), last=iso(last))


def web_signs(con, cfg: Config, start: datetime, is_internal, allowed) -> list[tuple[str, ReconSign]]:
    """(source, sign) from Zeek http.log (table web_hits, kinds request, recon_file and front_page;
    see parsers/zeek.py): recon files, content discovery and front-page probing by outside sources
    since ``start``."""
    if not _web_ok(con):
        return []
    r = cfg.recon
    out: list[tuple[str, ReconSign]] = []
    files: dict[str, dict] = {}
    for src, dst, kinds, paths, n, first, last in con.execute("""
            SELECT src_ip, dst_ip, list(DISTINCT label ORDER BY label), list(DISTINCT text ORDER BY text), sum(n),
                   min(first_ts), max(last_ts)
            FROM web_hits WHERE kind = 'recon_file' AND last_ts >= ? GROUP BY ALL
            HAVING count(DISTINCT label) >= ?""", [start, int(r.min_recon_files)]).fetchall():
        if not _inbound(src, dst, is_internal, allowed):
            continue
        g = files.setdefault(src, {"hosts": {}, "kinds": set(), "paths": set(), "n": 0, "first": first, "last": last})
        g["hosts"][dst] = g["hosts"].get(dst, 0) + int(n)
        g["kinds"] |= set(kinds)
        g["paths"] |= set(paths)
        g["n"] += int(n)
        g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
    for src, g in files.items():
        out.append((src, _sign(RECON_FILES, f"{len(g['kinds'])} kinds of recon file",
                               f"asked for {', '.join(sorted(g['paths'])[:8])}", g["hosts"], g["n"], g["first"], g["last"])))
    found: dict[str, dict] = {}
    for src, dst, hour, total, missing, first, last in con.execute("""
            SELECT src_ip, dst_ip, date_trunc('hour', first_ts) AS hour, sum(n), sum(n) FILTER (label = '404'),
                   min(first_ts), max(last_ts)
            FROM web_hits WHERE kind = 'request' AND last_ts >= ? GROUP BY ALL
            HAVING sum(n) >= ? AND coalesce(sum(n) FILTER (label = '404'), 0) >= ? * sum(n)""",
                                                             [start, int(r.discovery_min_requests),
                                                              float(r.discovery_min_missing_share)]).fetchall():
        if not _inbound(src, dst, is_internal, allowed):
            continue
        g = found.setdefault(src, {"hosts": {}, "n": 0, "miss": 0, "peak": 0, "first": first, "last": last})
        g["hosts"][dst] = g["hosts"].get(dst, 0) + int(total)
        g["n"] += int(total)
        g["miss"] += int(missing)
        g["peak"] = max(g["peak"], int(total))
        g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
    for src, g in found.items():
        out.append((src, _sign(CONTENT_DISCOVERY, "Path guessing",
                               f"{g['n']:,} requests, {g['miss'] / g['n']:.0%} answered not found (404); up to "
                               f"{g['peak']:,} to one host in an hour", g["hosts"], g["n"], g["first"], g["last"])))
    probes: dict[str, dict] = {}
    for src, hour, hosts, clients, n, first, last in con.execute("""
            SELECT src_ip, date_trunc('hour', first_ts), list(DISTINCT dst_ip), list(label), sum(n), min(first_ts),
                   max(last_ts)
            FROM web_hits WHERE kind = 'front_page' AND last_ts >= ? GROUP BY ALL
            HAVING count(DISTINCT dst_ip) >= ?""", [start, int(r.root_probe_min_hosts)]).fetchall():
        inside = [h for h in hosts if _inbound(src, h, is_internal, allowed)]
        if len(inside) < r.root_probe_min_hosts:
            continue
        g = probes.setdefault(src, {"hosts": {}, "clients": set(), "n": 0, "first": first, "last": last})
        for h in inside:
            g["hosts"][h] = g["hosts"].get(h, 0) + 1
        g["clients"] |= set(clients)
        g["n"] += int(n)
        g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
    for src, g in probes.items():
        clients = sorted(g["clients"])
        out.append((src, _sign(FRONT_PAGES, "Front-page probing",
                               f"asked for the front page (GET /) of {len(g['hosts']):,} hosts; client: "
                               f"{', '.join(clients[:5])}{client_hint(clients)}", g["hosts"], g["n"], g["first"], g["last"])))
    return out


def dns_signs(con, cfg: Config, start: datetime, is_internal, allowed) -> list[tuple[str, ReconSign]]:
    """(source, sign) from Zeek dns, http and ssl logs (web_hits kinds srv and oob): an address that
    asked for ``recon.srv_min_services`` or more SRV services in one clock hour (an outside one only
    when it asked one of your hosts), and an internal host that asked for an out-of-band test
    service (``recon.oob_names``), since ``start``."""
    if not _web_ok(con):
        return []
    r = cfg.recon
    out: list[tuple[str, ReconSign]] = []
    sweeps: dict[str, dict] = {}
    for src, hour, servers, services, n, first, last in con.execute("""
            SELECT src_ip, date_trunc('hour', first_ts), list(DISTINCT dst_ip), list(DISTINCT label ORDER BY label),
                   sum(n), min(first_ts), max(last_ts)
            FROM web_hits WHERE kind = 'srv' AND last_ts >= ? GROUP BY ALL
            HAVING count(DISTINCT label) >= ?""", [start, int(r.srv_min_services)]).fetchall():
        if allowed.label(src) is not None or (not is_internal(src) and not any(is_internal(d) for d in servers)):
            continue
        g = sweeps.setdefault(src, {"servers": {}, "services": set(), "peak": 0, "n": 0, "first": first, "last": last})
        for d in servers:
            g["servers"][d] = g["servers"].get(d, 0) + 1
        g["services"] |= set(services)
        g["peak"] = max(g["peak"], len(services))
        g["n"] += int(n)
        g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
    for src, g in sweeps.items():
        names = sorted(g["services"])
        out.append((src, _sign(SRV_SWEEP, "SRV record sweep",
                               f"up to {g['peak']:,} different SRV services in an hour ({', '.join(names[:6])}"
                               f"{', ...' if len(names) > 6 else ''}); asked of the DNS servers listed",
                               g["servers"], g["n"], g["first"], g["last"])))
    calls: dict[str, dict] = {}
    for src, label, name, dst, n, first, last in con.execute("""
            SELECT src_ip, label, text, dst_ip, sum(n), min(first_ts), max(last_ts)
            FROM web_hits WHERE kind = 'oob' AND last_ts >= ? GROUP BY ALL""", [start]).fetchall():
        if not is_internal(src) or allowed.label(src) is not None:
            continue                 # an outside address asking says nothing about your hosts
        g = calls.setdefault(src, {"labels": set(), "names": {}, "to": {}, "n": 0, "first": first, "last": last})
        g["labels"].add(label)
        g["names"][name] = g["names"].get(name, 0) + int(n)
        g["to"][dst] = g["to"].get(dst, 0) + int(n)
        g["n"] += int(n)
        g["first"], g["last"] = min(g["first"], first), max(g["last"], last)
    for src, g in calls.items():
        names = [k for k, _ in sorted(g["names"].items(), key=lambda kv: (-kv[1], kv[0]))]
        out.append((src, _sign(OOB, ", ".join(sorted(g["labels"])),
                               f"looked up or connected to {', '.join(names[:5])}"
                               f"{' and more' if len(names) > 5 else ''}: a scanner's test payload sent to this "
                               "host may have worked", g["to"], g["n"], g["first"], g["last"])))
    return out


# What the tools' own source says their clients send, by the client name a user agent starts with.
CLIENT_HINTS = {"go-http-client": "the default of ARTEX's enrichment probe and other Go tools",
                "norma": "ARTEX's page fetcher"}


def client_hint(clients: list[str]) -> str:
    said = [f"{c} is {CLIENT_HINTS[c.lower()]}" for c in clients if c.lower() in CLIENT_HINTS]
    return f" ({'; '.join(said)})" if said else ""


def collect(signs: list[tuple[str, ReconSign]], is_internal, nm: NetMap) -> tuple[list[ReconSource], int]:
    """Group signs by address: outside sources first, then the most hosts, then the address.
    Returns (the first MAX_RECON_SOURCES, how many there are in all)."""
    by: dict[str, ReconSource] = {}
    order = {k: i for i, k in enumerate(SIGN_TEXT)}
    for src, sign in signs:
        inside = is_internal(src)
        r = by.setdefault(src, ReconSource(source=src, internal=inside, network=nm.name(src) if inside else ""))
        r.signs.append(sign)
    for r in by.values():
        r.signs.sort(key=lambda s: (order.get(s.kind, len(order)), -s.hosts_total, s.label))
        r.first = min(s.first for s in r.signs)
        r.last = max(s.last for s in r.signs)
    ranked = sorted(by.values(), key=lambda r: (r.internal, -max(s.hosts_total for s in r.signs), r.source))
    return ranked[:MAX_RECON_SOURCES], len(ranked)


def mark(sources: list[ReconSource], findings: set[str], leads: set[str], published: set[str]) -> None:
    """Say on each recon source what else it is in this report."""
    for r in sources:
        r.also = ("finding" if r.source in findings else "lead" if r.source in leads
                  else "published address" if r.source in published else "")
