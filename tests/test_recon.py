"""Recon, the starting phase: the opening moves the agentic tools' own source describes are listed in
the Recon section, from either log, and never flag a source or change what else is found."""
import csv
import json
import os
import tempfile
import unittest

from pentaiwatch import config, explore, report
from pentaiwatch.errors import UserError
from pentaiwatch.pipeline import run
from tests import kit, sample

QUICK, DISCOVERY, PERSON = "198.51.100.150", "198.51.100.151", "198.51.100.152"
T = sample.T0 + 9000


def opener(src: str, hosts: list[str], ports: list[int], t: float, step: float = 0.3) -> list[dict]:
    """``src`` tries ``ports`` on each host, most of them refused, as a first look does."""
    out = []
    for h in hosts:
        for p in ports:
            out.append(kit.session(t, src, h, p, "SF" if p == 443 else "REJ"))
            t += step
        t += 5
    return out


def recon_sessions() -> list[dict]:
    rows = opener(QUICK, sample.HOSTS[:3], [22, 80, 443, 8080, 8443], T)
    # the Windows check holds the host-discovery set: only the larger one is named
    rows += opener(DISCOVERY, sample.HOSTS[5:7], [22, 80, 443, 445, 3389, 5985, 5986], T + 100)
    # an ordinary visitor: 80 then 443, and later the rest of the set, long after its opening move
    rows += opener(PERSON, sample.HOSTS[8:9], [80, 443], T + 200)
    rows += opener(PERSON, sample.HOSTS[8:9], [22, 8080, 8443], T + 900)
    return rows


FILES, FUZZ, ENRICH, CRAWLER = "198.51.100.160", "198.51.100.161", "198.51.100.162", "198.51.100.163"
WEB = "10.10.1.10"


def http(ts, src, dst, uri="/", ua="curl/8.5.0", status=200, method="GET"):
    row = kit.http_row(ts, src, dst, ua, uri=uri)
    row[kit.HTTP_FIELDS.index("method")] = method
    row[kit.HTTP_FIELDS.index("status_code")] = status
    return row


def web_rows() -> list[list]:
    rows = [http(T + i, FILES, WEB, uri) for i, uri in enumerate(
        ["/robots.txt", "/.well-known/security.txt", "/.well-known/openid-configuration?x=1", "/GraphQL/", "/openapi.json"])]
    rows += [http(T + 100 + i * 0.05, FUZZ, WEB, f"/guess{i}", ua="Fuzz Faster U Fool v2.1.0", status=404) for i in range(300)]
    rows += [http(T + 120 + i, FUZZ, WEB, "/admin", status=200) for i in range(20)]
    rows += [http(T + 400 + i * 2, ENRICH, h, "/", ua="Go-http-client/1.1") for i, h in enumerate(sample.HOSTS[:12])]
    # a search engine: robots.txt and the sitemap only, a front page or two, and busy but mostly found
    rows += [http(T + 600, CRAWLER, WEB, "/robots.txt"), http(T + 601, CRAWLER, WEB, "/sitemap.xml")]
    rows += [http(T + 700 + i, CRAWLER, WEB, f"/page{i % 40}", status=404 if i % 3 == 0 else 200) for i in range(400)]
    rows += [http(T + 800 + i, CRAWLER, h, "/") for i, h in enumerate(sample.HOSTS[:4])]
    # an internal client doing the same as the prober is not an outside source: left out
    rows += [http(T + 900 + i, "10.10.2.40", h, "/", ua="Go-http-client/1.1") for i, h in enumerate(sample.HOSTS[:12])]
    return rows


SERVER, DC, RESOLVER, CLIENT = "10.10.1.12", "10.10.1.5", "10.10.0.53", "10.10.2.40"
SRV = ["_ldap._tcp", "_kerberos._tcp", "_gc._tcp", "_kpasswd._tcp", "_sip._tls", "_sip._tcp", "_sip._udp",
       "_sipfederationtls._tcp", "_autodiscover._tcp", "_xmpp-server._tcp", "_xmpp-client._tcp", "_caldav._tcp",
       "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp", "_imaps._tcp", "_submission._tcp", "_pop3s._tcp",
       "_h323cs._tcp", "_h323ls._udp", "_ldaps._tcp", "_minecraft._tcp"]


def dns(ts, src, query, qtype="A", server=RESOLVER):
    row = kit.dns_row(ts, src, query, resolver=server)
    row[kit.DNS_FIELDS.index("qtype_name")] = qtype
    return row


def dns_rows() -> list[list]:
    rows = [dns(T + i, FILES, f"{svc}.corp.example", "SRV", server=DC) for i, svc in enumerate(SRV)]
    # a Windows client finding its domain controller: a handful of services, many times
    rows += [dns(T + 100 + i, CLIENT, f"{svc}.dc._msdcs.corp.example", "SRV")
             for i, svc in enumerate(["_ldap._tcp", "_kerberos._tcp", "_gc._tcp", "_kpasswd._tcp"] * 5)]
    rows += [dns(T + 200, SERVER, "c58bduhe008dovpvhvugcbemp63evi1ai.oast.fun"), dns(T + 201, SERVER, "x.OAST.pro."),
             dns(T + 202, CLIENT, "notoast.fun"), dns(T + 203, FUZZ, "abc.oast.me")]
    return rows


class Recon(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def analyze(self, sessions, zeek=True, firewall=False, settings=None, http_log=None, dns_log=None):
        src = os.path.join(self.tmp.name, f"in{len(os.listdir(self.tmp.name))}")
        os.makedirs(src)
        if zeek:
            kit.write_zeek_conn(os.path.join(src, "conn.log"), sessions)
        if http_log is not None:
            kit.write_zeek_log(os.path.join(src, "http.log"), "http", kit.HTTP_FIELDS, kit.HTTP_TYPES, http_log)
        if dns_log is not None:
            kit.write_zeek_log(os.path.join(src, "dns.log"), "dns", kit.DNS_FIELDS, kit.DNS_TYPES, dns_log)
        if firewall:
            kit.write_paloalto(os.path.join(src, "traffic.csv"), sessions)
        if settings is not None:
            with open(os.path.join(src, "pentaiwatch.json"), "w", encoding="utf-8") as fh:
                json.dump(settings, fh)
        res, paths = run([src], os.path.join(src, "out"))
        with open(paths["report.md"], encoding="utf-8") as fh:
            return res, res["detection"], fh.read()

    def test_starter_port_sets_are_listed_from_either_log(self):
        for zeek, firewall in ((True, False), (False, True)):
            with self.subTest(zeek=zeek, firewall=firewall):
                _, det, md = self.analyze(sample.sessions() + recon_sessions(), zeek, firewall)
                got = {r["source"]: r for r in det["recon"]}
                self.assertEqual(sorted(got), sorted([QUICK, DISCOVERY]))
                [q] = got[QUICK]["signs"]
                self.assertEqual((q["kind"], q["label"], q["hosts_total"], q["events"]),
                                 ("starter_ports", "Quick web and SSH check (Strix, Decepticon)", 3, 15))
                self.assertEqual(q["hosts"], sorted(sample.HOSTS[:3]))
                [d] = got[DISCOVERY]["signs"]
                self.assertEqual(d["label"], "Windows and SSH service check (Strix)")
                self.assertFalse(got[QUICK]["internal"])
                self.assertIn("## Recon: the starting phase", md)
                self.assertLess(md.index("## Recon: the starting phase"), md.index("## Agentic activity"))
                self.assertIn("| 198.51.100.150 ([on the map](explorer.html#source=198.51.100.150)) | "
                              "**Opened with a tool's starter port set** (Quick web and SSH check "
                              "(Strix, Decepticon))", md)
                cov = {c["detector"]: c for c in det["coverage"]}
                self.assertEqual(cov["Recon: tools' starter port sets"]["techniques"], ["T1595.001", "AML.T0116"])

    def test_recon_never_changes_what_is_found(self):
        _, before, _ = self.analyze(sample.sessions())
        _, after, _ = self.analyze(sample.sessions() + recon_sessions())
        self.assertEqual([f["source"] for f in after["findings"]], [f["source"] for f in before["findings"]])
        self.assertNotIn(QUICK, {f["source"] for f in after["findings"]})
        # the sample's agent and scanner try far more than a starter set on a host: not listed
        self.assertNotIn(sample.AGENT, {r["source"] for r in after["recon"]})
        self.assertNotIn(sample.SCANNER, {r["source"] for r in after["recon"]})

    def test_extra_ports_and_the_opening_window_are_settings(self):
        rows = opener(QUICK, sample.HOSTS[:1], [21, 22, 23, 25, 80, 443, 8080, 8443], T)
        _, det, _ = self.analyze(sample.sessions() + rows)
        self.assertNotIn(QUICK, {r["source"] for r in det["recon"]})         # two extra allowed, three tried
        _, det, _ = self.analyze(sample.sessions() + rows, settings={"recon": {"max_extra_ports": 3}})
        self.assertIn(QUICK, {r["source"] for r in det["recon"]})
        _, det, _ = self.analyze(sample.sessions() + recon_sessions(), settings={"recon": {"opener_seconds": 1000}})
        self.assertIn(PERSON, {r["source"] for r in det["recon"]})
        _, det, md = self.analyze(sample.sessions() + recon_sessions(), settings={"recon": {"check": False}})
        self.assertEqual(det["recon"], [])
        self.assertIn("Recon: not checked (recon.check is off)", md)

    def test_a_recon_source_that_is_also_a_finding_says_so(self):
        rows = opener(sample.AGENT, sample.HOSTS[30:32], [22, 80, 443, 8080, 8443], sample.T0 + 30)
        _, det, md = self.analyze(sample.sessions() + rows)
        [r] = [r for r in det["recon"] if r["source"] == sample.AGENT]
        self.assertEqual(r["also"], "finding")
        self.assertIn("also a finding", md)

    def test_web_recon_from_http_log(self):
        _, det, md = self.analyze(sample.sessions(), http_log=web_rows())
        got = {r["source"]: {g["kind"]: g for g in r["signs"]} for r in det["recon"]}
        self.assertEqual(sorted(got), sorted([FILES, FUZZ, ENRICH]))
        f = got[FILES]["recon_files"]
        self.assertEqual((f["label"], f["hosts"], f["events"]), ("5 kinds of recon file", [WEB], 5))
        self.assertIn("/graphql", f["detail"])
        c = got[FUZZ]["content_discovery"]
        self.assertEqual((c["events"], c["hosts"]), (320, [WEB]))
        self.assertIn("94% answered not found", c["detail"])
        p = got[ENRICH]["front_pages"]
        self.assertEqual(p["hosts_total"], 12)
        self.assertIn("Go-http-client is the default of ARTEX's enrichment probe", p["detail"])
        cov = {c["detector"]: c["status"] for c in det["coverage"]}
        self.assertEqual(cov["Recon: web recon files, path guessing and front-page probing"], "checked")
        self.assertIn("**Guessed paths** (Path guessing)", md)

    def test_web_recon_without_http_log_or_with_the_check_off(self):
        _, det, _ = self.analyze(sample.sessions())
        cov = {c["detector"]: c["status"] for c in det["coverage"]}
        self.assertEqual(cov["Recon: web recon files, path guessing and front-page probing"], "not checked")
        _, det, _ = self.analyze(sample.sessions(), http_log=web_rows(), settings={"recon": {"check": False}})
        self.assertEqual(det["recon"], [])
        # the web settings' own matches still work with recon off, and recon works with web off
        _, det, _ = self.analyze(sample.sessions(), http_log=web_rows(), settings={"web": {"check": False}})
        self.assertEqual(len(det["recon"]), 3)
        self.assertEqual(det["tool_clients"], [])

    def test_web_recon_thresholds_are_settings(self):
        _, det, _ = self.analyze(sample.sessions(), http_log=web_rows(),
                                 settings={"recon": {"min_recon_files": 2, "root_probe_min_hosts": 4,
                                                     "discovery_min_missing_share": 0.3}})
        self.assertIn(CRAWLER, {r["source"] for r in det["recon"]})

    def test_dns_recon_srv_sweep_and_out_of_band_services(self):
        _, det, md = self.analyze(sample.sessions(), dns_log=dns_rows())
        got = {r["source"]: {g["kind"]: g for g in r["signs"]} for r in det["recon"]}
        self.assertEqual(sorted(got), sorted([FILES, SERVER]))
        sw = got[FILES]["srv_sweep"]
        self.assertEqual((sw["hosts"], sw["events"]), ([DC], 22))
        self.assertIn("up to 22 different SRV services in an hour", sw["detail"])
        ob = got[SERVER]["oob_callback"]
        self.assertEqual((ob["label"], ob["events"], ob["hosts"]), ("interactsh (nuclei, Strix)", 2, [RESOLVER]))
        self.assertIn("c58bduhe008dovpvhvugcbemp63evi1ai.oast.fun", ob["detail"])
        [srv] = [r for r in det["recon"] if r["source"] == SERVER]
        self.assertTrue(srv["internal"])
        self.assertEqual([r["source"] for r in det["recon"]][-1], SERVER)          # outside sources first
        cov = {c["detector"]: c for c in det["coverage"]}
        row = cov["Recon: SRV record sweeps and out-of-band test services"]
        self.assertEqual((row["status"], row["techniques"]), ("checked", ["T1590.002", "T1595.002", "AML.T0116"]))
        self.assertIn("10.10.1.12 (internal host)", md)

    def test_dns_recon_thresholds_are_settings(self):
        _, det, _ = self.analyze(sample.sessions(), dns_log=dns_rows(),
                                 settings={"recon": {"srv_min_services": 4, "oob_names": {"interactsh (nuclei, Strix)": []}}})
        got = {r["source"]: [g["kind"] for g in r["signs"]] for r in det["recon"]}
        self.assertEqual(got, {FILES: ["srv_sweep"], CLIENT: ["srv_sweep"]})

    def test_the_recon_report_files(self):
        src = os.path.join(self.tmp.name, "files")
        os.makedirs(src)
        kit.write_zeek_conn(os.path.join(src, "conn.log"), sample.sessions() + recon_sessions())
        kit.write_zeek_log(os.path.join(src, "dns.log"), "dns", kit.DNS_FIELDS, kit.DNS_TYPES,
                           dns_rows() + [dns(T + 300, SERVER, "=cmd|x.oast.fun")])
        _, paths = run([src], os.path.join(src, "out"))
        self.assertTrue({"recon.md", "recon.html", "recon.csv"} <= set(paths))
        with open(paths["recon.csv"], encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual([(r["address"], r["recon_seen"]) for r in rows],
                         [(QUICK, "Opened with a tool's starter port set"),
                          (DISCOVERY, "Opened with a tool's starter port set"), (FILES, "Asked for many SRV services"),
                          (SERVER, "Called an out-of-band test service")])
        self.assertEqual(rows[0]["hosts"], " ".join(sorted(sample.HOSTS[:3])))
        self.assertEqual(rows[-1]["internal"], "yes")
        self.assertTrue(rows[-1]["detail"].startswith("looked up or connected to"))
        with open(paths["recon.md"], encoding="utf-8") as fh:
            md = fh.read()
        self.assertTrue(md.startswith("# PentAIWatch recon report"))
        self.assertIn("| Recon: tools' starter port sets | Checked |", md)
        self.assertNotIn("## Agentic activity", md)
        with open(paths["recon.html"], encoding="utf-8") as fh:
            self.assertIn("<title>PentAIWatch recon report</title>", fh.read())

    def test_recon_on_the_explorer(self):
        src = os.path.join(self.tmp.name, "map")
        os.makedirs(src)
        kit.write_zeek_conn(os.path.join(src, "conn.log"), sample.sessions() + recon_sessions())
        kit.write_zeek_log(os.path.join(src, "http.log"), "http", kit.HTTP_FIELDS, kit.HTTP_TYPES, web_rows())
        kit.write_zeek_log(os.path.join(src, "dns.log"), "dns", kit.DNS_FIELDS, kit.DNS_TYPES, dns_rows())
        res, paths = run([src], os.path.join(src, "out"))
        with open(paths["explorer.html"], encoding="utf-8") as fh:
            scene = explore.read_data(fh.read())
        by = {s["ip"]: s for s in scene["sources"]}
        recon = {r["source"] for r in res["detection"]["recon"] if not r["internal"]}
        # every outside address with recon is drawn; those that did not sweep after the sweeps, as recon only
        self.assertLessEqual(recon, set(by))
        only = [s["ip"] for s in scene["sources"] if s.get("recon_only")]
        self.assertEqual(sorted(only), sorted(recon - {f["source"] for f in res["detection"]["findings"]}
                                              - {s["ip"] for s in scene["sources"] if not s.get("recon_only")}))
        self.assertEqual(scene["sources"][-len(only):], [by[ip] for ip in only])
        q = by[QUICK]
        self.assertEqual((q["flagged"], q["label"], q["recon"][0]["kind"]),
                         (False, explore.RECON_ONLY, "starter_ports"))
        hosts = {h["ip"]: i for i, h in enumerate(scene["hosts"])}
        self.assertEqual(sorted(q["recon_hosts"]), sorted(hosts[ip] for ip in sample.HOSTS[:3]))
        self.assertEqual(sorted(q["tried"]), sorted(q["recon_hosts"]))
        # a web-only address has no session to draw, but its recon still points at the host it read
        f = by[FILES]
        self.assertEqual((f["tried"], f["services_probed"]), ([], 0))
        self.assertEqual(f["recon_hosts"], [hosts[WEB]])
        self.assertEqual(scene["counts"]["recon"], len(recon))
        self.assertEqual(scene["counts"]["recon_drawn"], len(recon))
        with open(paths["report.md"], encoding="utf-8") as fh:
            self.assertIn(f"| {FILES} ([on the map](explorer.html#source={FILES})) |", fh.read())
        # the findings and their beams are as without recon
        self.assertEqual([s["ip"] for s in scene["sources"] if s["flagged"]],
                         [f["source"] for f in res["detection"]["findings"]])

    def test_a_recon_csv_cell_cannot_be_a_formula(self):
        self.assertEqual(report._csv_cell("=cmd|x"), "'=cmd|x")
        self.assertEqual(report._csv_cell("-1"), "'-1")
        self.assertEqual(report._csv_cell("10.0.0.1"), "10.0.0.1")

    def test_bad_settings_are_refused(self):
        for bad in ({"opener_seconds": 0}, {"max_extra_ports": -1}, {"starter_sets": {"x": [80]}},
                    {"starter_sets": {"x": [80, 70000]}}, {"recon_files": {"x": ["robots.txt"]}},
                    {"discovery_min_missing_share": 0}, {"root_probe_min_hosts": 0}, {"srv_min_services": 1},
                    {"oob_names": {"x": ["oast"]}}):
            with self.subTest(bad=bad):
                cfg = config.Config()
                with self.assertRaises(UserError):
                    config._apply(cfg, {"recon": bad}, "pentaiwatch.json", "")
                    config.check(cfg, "pentaiwatch.json")


if __name__ == "__main__":
    unittest.main()
