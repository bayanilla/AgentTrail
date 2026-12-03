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
SIGN_TEXT = {
    STARTER_PORTS: "Opened with a tool's starter port set",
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
