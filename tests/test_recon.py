"""Recon, the starting phase: the opening moves the agentic tools' own source describes are listed in
the Recon section, from either log, and never flag a source or change what else is found."""
import json
import os
import tempfile
import unittest

from pentaiwatch import config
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


class Recon(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def analyze(self, sessions, zeek=True, firewall=False, settings=None):
        src = os.path.join(self.tmp.name, f"in{len(os.listdir(self.tmp.name))}")
        os.makedirs(src)
        if zeek:
            kit.write_zeek_conn(os.path.join(src, "conn.log"), sessions)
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
                self.assertIn("| 198.51.100.150 | **Quick web and SSH check (Strix, Decepticon)**", md)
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
        self.assertIn("a finding below", md)

    def test_bad_settings_are_refused(self):
        for bad in ({"opener_seconds": 0}, {"max_extra_ports": -1}, {"starter_sets": {"x": [80]}},
                    {"starter_sets": {"x": [80, 70000]}}):
            with self.subTest(bad=bad):
                cfg = config.Config()
                with self.assertRaises(UserError):
                    config._apply(cfg, {"recon": bad}, "pentaiwatch.json", "")
                    config.check(cfg, "pentaiwatch.json")


if __name__ == "__main__":
    unittest.main()
