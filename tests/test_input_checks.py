"""Damaged or unexpected input: rows that cannot be read are left out with the line they were on,
a file that gives nothing or loses many rows is named in a warning, and a file that is neither
log says why."""
import csv
import gzip
import os
import tempfile
import unittest

from pentaiwatch.config import Config
from pentaiwatch.errors import UserError
from pentaiwatch.load import load
from pentaiwatch.pipeline import input_warnings, run
from tests import kit

SESSIONS = [kit.session(1_700_000_000 + i * 5, "203.0.113.9", f"10.0.0.{i % 20 + 1}", 22 + i % 5,
                        state="S0" if i % 3 else "SF") for i in range(30)]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.n = 0

    def path(self, name):
        self.n += 1
        d = os.path.join(self.dir, str(self.n))
        os.makedirs(d)
        return os.path.join(d, name)

    def load(self, *paths):
        cfg = Config()
        ds = load(list(paths), workdir=os.path.join(self.dir, "work"), options={"paloalto": cfg.paloalto})
        self.addCleanup(ds.close)
        return ds

    def stats(self, ds, name):
        return next(s for s in ds.stats if s.file == name)


class PaloAltoRowTests(Base):
    def write(self, rows_edit):
        h, rows = kit.paloalto_rows(SESSIONS)
        rows = [list(r) for r in rows]
        rows_edit(h, rows)
        path = self.path("traffic.csv")
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(h)
            w.writerows(rows)
        return path

    def test_a_field_too_many_is_left_out_with_its_line(self):
        def edit(h, rows):
            rule = h.index("Rule")
            for i in (4, 9):                  # an unquoted comma in the rule name splits it in two
                rows[i][rule:rule + 1] = ["inbound", " web"]
        ds = self.load(self.write(edit))
        st = self.stats(ds, "traffic.csv")
        self.assertEqual(len(ds.flows), 28)
        why = next(w for w in st.dropped if w.startswith("row has more fields"))
        self.assertEqual(st.lines[why], [6, 11])          # header is line 1, rows[0] is line 2

    def test_a_row_cut_short_is_left_out(self):
        def edit(h, rows):
            rows[-1][:] = rows[-1][:5]
        ds = self.load(self.write(edit))
        st = self.stats(ds, "traffic.csv")
        self.assertEqual(len(ds.flows), 29)
        why = next(w for w in st.dropped if w.startswith("row has fewer fields"))
        self.assertEqual(st.lines[why], [31])

    def test_bad_addresses_named_with_lines(self):
        def edit(h, rows):
            src = h.index("Source address")
            for r in rows:
                r[src] = "not-an-address"
        path = self.write(edit)
        with self.assertRaises(UserError) as cm:
            run([path], os.path.join(self.dir, "out"))
        self.assertIn("missing or invalid IP (30 rows, e.g. lines 2, 3, 4)", str(cm.exception))

    def test_syslog_line_without_a_log_type(self):
        path = kit.write_paloalto_syslog(self.path("fw.log"), SESSIONS)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("Nov 18 11:00:00 fw01 some other message\n")
        st = self.stats(self.load(path), "fw.log")
        self.assertEqual(st.lines["line has no TRAFFIC or THREAT field (not a Palo Alto log line)"], [31])


class ZeekRowTests(Base):
    def conn(self, edit):
        path = kit.write_zeek_conn(self.path("conn.log"), SESSIONS)
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        edit(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return path

    def test_column_count(self):
        first = None

        def edit(lines):
            nonlocal first
            first = next(i for i, x in enumerate(lines) if not x.startswith("#"))
            lines[first] = lines[first].rsplit("\t", 2)[0]
        st = self.stats(self.load(self.conn(edit)), "conn.log")
        why = next(w for w in st.dropped if w.startswith("row has fewer columns than"))
        self.assertEqual(st.lines[why], [first + 1])

    def test_header_lines_cut_off(self):
        """Without its # lines a TSV conn.log is not recognised; the run says what was looked for."""
        path = self.conn(lambda lines: lines.__setitem__(slice(None), [x for x in lines if not x.startswith("#")]))
        with self.assertRaises(UserError) as cm:
            run([path], os.path.join(self.dir, "out"))
        self.assertIn("conn.log: left out: not recognised as a Zeek log (# header lines with #fields",
                      str(cm.exception))

    def test_fields_line_with_spaces(self):
        def edit(lines):
            i = next(i for i, x in enumerate(lines) if x.startswith("#fields"))
            lines[i] = lines[i].replace("\t", " ")
        st = self.stats(self.load(self.conn(edit)), "conn.log")
        self.assertTrue(any(w.startswith("the #fields line is not separated") for w in st.dropped))

    def test_broken_json_line(self):
        path = self.path("conn.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('{"ts":1700000000.0,"uid":"C1","id.orig_h":"203.0.113.9","id.orig_p":4000,'
                     '"id.resp_h":"10.0.0.1","id.resp_p":22,"proto":"tcp","conn_state":"S0"}\n')
            fh.write('{"ts":1700000001.0,"uid":"C2","id.orig_h":"203.0.113.9"\n')
        st = self.stats(self.load(path), "conn.json")
        self.assertEqual(st.lines["not a valid JSON record (cut short, or two records on one line?)"], [2])

    def test_truncated_gz(self):
        path = kit.write_zeek_conn(self.path("conn.log"), SESSIONS * 50)
        with open(path, "rb") as fh, gzip.open(path + ".gz", "wb") as out:
            out.write(fh.read())
        with open(path + ".gz", "rb") as fh:
            data = fh.read()
        os.remove(path)
        with open(path + ".gz", "wb") as fh:
            fh.write(data[: len(data) // 2])
        st = self.stats(self.load(path + ".gz"), "conn.log.gz")
        self.assertTrue(any("the .gz file ends early" in n for n in st.notes), st.notes)


class UnknownFileTests(Base):
    def test_reasons(self):
        empty = self.path("empty.log")
        open(empty, "w").close()
        binary = self.path("capture.bin")
        with open(binary, "wb") as fh:
            fh.write(bytes(range(256)) * 4)
        notgz = self.path("conn.log.gz")
        with open(notgz, "w") as fh:
            fh.write("plain text\n")
        other = self.path("notes.csv")
        with open(other, "w") as fh:
            fh.write("name,value\na,b\n")
        ds = self.load(kit.write_zeek_conn(self.path("conn.log"), SESSIONS), empty, binary, notgz, other)
        why = {s.file: s.notes[0] for s in ds.stats if s.fmt == "unknown"}
        self.assertEqual(why["empty.log"], "left out: the file is empty")
        self.assertIn("not text", why["capture.bin"])
        self.assertIn("not gzip-compressed", why["conn.log.gz"])
        self.assertIn("a header row naming source and destination address columns", why["notes.csv"])


class WarningTests(unittest.TestCase):
    def test_damaged_share_and_nothing_kept(self):
        from pentaiwatch.schema import ParseStats
        a = ParseStats(file="a.csv", fmt="paloalto", read=100, kept=60)
        for n in range(40):
            a.line = n + 2
            a.drop("missing or invalid IP")
        b = ParseStats(file="b.csv", fmt="paloalto", read=10, kept=0)
        b.drop("missing or invalid IP")
        c = ParseStats(file="c.csv", fmt="paloalto", read=100, kept=50)
        for _ in range(50):
            c.drop("session-start record (each session is counted from its end record)")
        warnings = input_warnings([a, b, c])
        self.assertEqual(len(warnings), 2)
        self.assertIn("a.csv: 40 of 100 rows (40%) could not be read", warnings[0])
        self.assertIn("e.g. lines 2, 3, 4", warnings[0])
        self.assertIn("b.csv: none of its 10 rows could be used", warnings[1])


if __name__ == "__main__":
    unittest.main()
