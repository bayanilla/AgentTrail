"""PentAIWatch was renamed to Spotter. The old names keep working: python -m pentaiwatch, the
PENTAIWATCH_* settings, a pentaiwatch.json settings file and the pentaiwatch_runs/ folder."""
import os
import subprocess
import sys
import tempfile
import unittest

from spotter import config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def python(*args, env=None, cwd=ROOT):
    full = {**os.environ, "PYTHONPATH": ROOT, **(env or {})}
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, env=full, cwd=cwd, timeout=60)


class OldNames(unittest.TestCase):
    def test_python_m_pentaiwatch_still_runs(self):
        r = python("-m", "pentaiwatch", "--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Spotter 0.1.0", r.stdout)
        self.assertIn("now Spotter", r.stderr)

    def test_old_settings_names_are_read(self):
        code = "import os, spotter; print(os.environ.get('SPOTTER_PARSE_WORKERS'))"
        self.assertEqual(python("-c", code, env={"PENTAIWATCH_PARSE_WORKERS": "3"}).stdout.strip(), "3")

    def test_new_settings_name_wins(self):
        code = "import os, spotter; print(os.environ.get('SPOTTER_PARSE_WORKERS'))"
        env = {"PENTAIWATCH_PARSE_WORKERS": "3", "SPOTTER_PARSE_WORKERS": "2"}
        self.assertEqual(python("-c", code, env=env).stdout.strip(), "2")

    def test_both_settings_file_names(self):
        self.assertTrue(config.is_config_file("/x/spotter.json"))
        self.assertTrue(config.is_config_file("/x/PentAIWatch.json"))
        self.assertFalse(config.is_config_file("/x/other.json"))

    def test_serve_keeps_the_old_runs_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "pentaiwatch_runs"))
            code = ("import sys, spotter.web.server as s; from spotter.cli import main\n"
                    "s.serve = lambda host, port, data_dir, *a: print('DATA', data_dir)\n"
                    "sys.exit(main(['serve']))")
            r = python("-c", code, cwd=tmp)
            self.assertIn("DATA pentaiwatch_runs", r.stdout, r.stderr)
            os.mkdir(os.path.join(tmp, "spotter_runs"))
            self.assertIn("DATA spotter_runs", python("-c", code, cwd=tmp).stdout)
