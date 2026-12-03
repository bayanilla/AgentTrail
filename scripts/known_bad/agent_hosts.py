#!/usr/bin/env python3
"""Merge the AI agent hosts list into spotter/data/known_bad.csv, the bundled list.

The list (scripts/known_bad/agent_hosts_2026_12.csv, received 2026-12-03, kept exactly as received)
names about 7,000 addresses seen hosting AI pentest agents (ARTEX, CyberStrikeAI, PentAGI,
hermes-agent, Viper, RedAmon and others), one row each: the tools, the list's own level for each
tool (confirmed or probable), the kind of network, ASN, owner, country, first and last date seen,
any command-and-control framework seen there and any cluster name.

How it is merged:
  * confirmed is high confidence, probable is medium; with several tools, the best level counts.
  * Addresses the list puts on a CDN network are left out: a CDN address (mostly Cloudflare) fronts
    thousands of unrelated sites, so a match would say nothing about who was behind a session.
  * An address a vendor already published keeps its row, its publisher's name, confidence and
    reference: the publisher's own caution stands. The list's tools and dates are added to it.
  * An address inside a published range gets a row of its own that names both, with the range's
    confidence, and both references.
  * Every merged row carries three more columns: tools (separated by |), first_seen, last_seen.
    The name says which tool, at what level, where and when, so every match shows it.

Run it again whenever known_bad.csv is rebuilt (build.py writes only the published rows) or the list
changes. It is idempotent: rows it added earlier are dropped first and published rows restored.

  python scripts/known_bad/agent_hosts.py scripts/known_bad/agent_hosts_2026_12.csv spotter/data/known_bad.csv

Nothing here downloads anything; Spotter itself never goes online.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import sys

LIST = "AI agent hosts list"
REFERENCE = f"{LIST}, received 2026-12-03 (scripts/known_bad/agent_hosts_2026_12.csv)"
MARK = f" / also on the {LIST}: "
LEVEL = {"confirmed": "high", "probable": "medium"}
RANK = {"high": 0, "medium": 1, "low": 2, "": 3}
HEADER = ["address", "name", "confidence", "reference", "tools", "first_seen", "last_seen"]
NOTE = "# Merged by scripts/known_bad/agent_hosts.py:"


def describe(r: dict) -> str:
    """The list's own words for one address, as one line."""
    tools = ", ".join(f"{t} ({lv})" for t, lv in zip(r["tools"].split("|"), r["levels"].split("|")))
    where = " ".join(p for p in (r["asn"], r["org"]) if p)
    where = ", ".join(p for p in (f"{r['network']} network" if r["network"] else "", where, r["country"]) if p)
    parts = [tools, where, f"seen {r['first_seen']} to {r['last_seen']}"]
    if r["c2"]:
        parts.append("C2 " + r["c2"].replace("|", ", "))
    if r["clusters"]:
        parts.append("cluster " + r["clusters"].replace("|", ", "))
    return "; ".join(p for p in parts if p)


def confidence(r: dict) -> str:
    return min((LEVEL.get(lv, "") for lv in r["levels"].split("|")), key=RANK.get)


def published(path: str) -> tuple[list[str], list[list[str]]]:
    """The comment lines and the published rows of the bundled list, as build.py wrote them."""
    comments, rows = [], []
    with open(path, encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if not row:
                continue
            if row[0].startswith("#"):
                if not row[0].startswith(NOTE) and not ",".join(row).startswith("#   "):
                    comments.append(",".join(row))
                continue
            if row[0] == "address":
                continue
            if len(row) > 3 and row[3].endswith(REFERENCE):
                continue
            rows.append([row[0], row[1].split(MARK)[0], row[2], row[3]])
    return comments, rows


def merge(list_path: str, bundled_path: str) -> str:
    with open(list_path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    comments, rows = published(bundled_path)
    with open(list_path, encoding="utf-8", newline="") as fh:
        agents = list(csv.DictReader(fh))
    by_net = {row[0]: row for row in rows}
    ranges = sorted(((ipaddress.ip_network(row[0]), row) for row in rows
                     if ipaddress.ip_network(row[0]).num_addresses > 1), key=lambda x: -x[0].prefixlen)
    extra = {row[0]: ["", "", ""] for row in rows}
    added, skipped_cdn, merged, in_range, seen = [], 0, 0, 0, set()
    for r in agents:
        net = str(ipaddress.ip_network(r["indicator"].strip(), strict=False))
        if net in seen:
            continue
        seen.add(net)
        if r["network"].strip().lower() == "cdn":
            skipped_cdn += 1
            continue
        text, cols = describe(r), [r["tools"], r["first_seen"], r["last_seen"]]
        if net in by_net:
            row = by_net[net]
            row[1] = f"{row[1]}{MARK}{text}"
            extra[net] = cols
            merged += 1
            continue
        addr = ipaddress.ip_network(net)
        cover = next((row for n, row in ranges if n.version == addr.version and addr.subnet_of(n)), None)
        if cover:
            added.append([net, f"{cover[1]}{MARK}{text}", cover[2], f"{cover[3]} ; {REFERENCE}", *cols])
            in_range += 1
        else:
            added.append([net, f"{LIST}: {text}", confidence(r), REFERENCE, *cols])
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    for c in comments:
        out.write(c + "\n")
    out.write(f"{NOTE} {len(added) + merged:,} addresses from the {LIST} received 2026-12-03\n")
    out.write(f"#   (sha256 {digest}): {len(added) - in_range:,} new, {merged} already published (tools and\n")
    out.write(f"#   dates added), {in_range} inside a published range; {skipped_cdn} on CDN networks left out.\n")
    w.writerow(HEADER)
    for row in rows:
        w.writerow(row + extra[row[0]])
    for row in added:
        w.writerow(row)
    return out.getvalue()


def main(list_path: str, bundled_path: str) -> None:
    text = merge(list_path, bundled_path)
    with open(bundled_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
