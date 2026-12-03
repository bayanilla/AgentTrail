"""Themes: Graphite is the default on every page Spotter makes, and the others can be picked."""
import re
import unittest

from spotter import explore, report, theme
from spotter.web import pages
from tests.test_explore import PageTests


class Themes(unittest.TestCase):
    def test_graphite_is_the_default_and_the_list_is_bays(self):
        self.assertEqual(theme.DEFAULT, "graphite")
        self.assertEqual([label for _, label in theme.THEMES], ["Graphite", "SOC Dark", "Olive Drab", "Matrix", "Light"])

    def test_every_page_opens_in_graphite_with_the_picker(self):
        upload, _ = pages.page("Spotter", "<h1>x</h1>")
        explorer = explore.html(PageTests.SCENE, PageTests.RES)
        written = report.to_html("# Title\n")
        for name, doc in (("upload", upload), ("explorer", explorer), ("report", written)):
            self.assertIn('<html lang="en" data-theme="graphite">', doc, name)
            self.assertIn('<select id="theme-choice"', doc, name)
            self.assertIn(f"<script>{theme.INIT_JS}</script>", doc, name)
            for key in theme.NAMES:
                self.assertIn(f'[data-theme="{key}"]', doc, name)
            # the theme script runs in the head, before anything is drawn
            self.assertLess(doc.index(theme.INIT_JS), doc.index("<body"), name)

    def test_every_theme_sets_every_colour(self):
        keys = set(theme.PALETTES[theme.DEFAULT])
        for name, palette in theme.PALETTES.items():
            self.assertEqual(set(palette), keys, name)
        # the pages read only colours the themes set (or that they set themselves)
        texts = [explore._read(n) for n in ("explorer.css", "timeline3d.css", "explorer.js", "timeline3d.js")]
        texts.append(pages.asset("web.css"))
        used, own = set(), set()
        for text in texts:
            used |= set(re.findall(r"var\(--([a-z0-9-]+)", text)) | set(re.findall(r"css\('--([a-z0-9-]+)'\)", text))
            own |= set(re.findall(r"--([a-z0-9-]+)\s*:", text)) | set(re.findall(r"setProperty\('--([a-z0-9-]+)'", text))
        self.assertEqual(used - own - {"mono"} - keys, set())
