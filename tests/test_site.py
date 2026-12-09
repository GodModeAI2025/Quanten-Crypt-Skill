"""Offline publication checks for the GitHub Pages landing page."""
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.urls = []
        self.links = []
        self.anchor = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        for attr in ("href", "src"):
            if attr in attrs:
                self.urls.append(attrs[attr])
        if tag == "a":
            self.anchor = (attrs, [])

    def handle_data(self, data):
        if self.anchor is not None:
            self.anchor[1].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.anchor is not None:
            attrs, text = self.anchor
            self.links.append((attrs, " ".join("".join(text).split())))
            self.anchor = None


class PublishedPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = Page()
        cls.page.feed((DOCS / "index.html").read_text(encoding="utf-8"))
        cls.page.close()

    def test_local_references_work_under_project_prefix(self):
        self.assertEqual(len(set(self.page.ids)), len(self.page.ids))
        for url in self.page.urls:
            with self.subTest(url=url):
                parsed = urlsplit(url)
                if parsed.scheme or parsed.netloc:
                    continue
                if parsed.path:
                    path = Path(unquote(parsed.path))
                    self.assertFalse(path.is_absolute())
                    target = (DOCS / path).resolve()
                    self.assertIn(DOCS, target.parents)
                    self.assertTrue(target.is_file())
                elif parsed.fragment:
                    self.assertIn(unquote(parsed.fragment), self.page.ids)

    def test_impressum_is_linked_by_name(self):
        destinations = [attrs.get("href") for attrs, label in self.page.links
                        if label.casefold() == "impressum"]
        self.assertTrue(destinations)
        self.assertEqual(set(destinations), {"https://godmodeai2025.github.io/MarkZimmermann/"})

    def test_download_calls_to_action_serve_current_skill(self):
        downloads = [(attrs["href"], label) for attrs, label in self.page.links if "download" in attrs]
        self.assertTrue(downloads)
        versions = set()
        for url, label in downloads:
            self.assertEqual((DOCS / url).resolve(), DOCS / "pq-transition-skill.zip")
            versions.update(re.findall(r"\b\d+\.\d+\.\d+\b", label))
        plugin = json.loads((ROOT / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(versions, {plugin["version"]})
        subprocess.run([sys.executable, "-B", str(ROOT / "tools/package_skill.py"), "--check"],
                       check=True)
