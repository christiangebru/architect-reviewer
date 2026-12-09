"""The web UI's stylesheet ships with the package (no CDN), and every
Tailwind class used in adre/web.py is in it."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "adre", "web.py")
CSS = os.path.join(ROOT, "adre", "static", "adre.css")


def css_escape(token):
    return re.sub(r"([:/\[\]\.%#(),!])", r"\\\1", token)


class StylesheetTests(unittest.TestCase):
    def setUp(self):
        with open(WEB, encoding="utf-8") as handle:
            self.source = handle.read()
        with open(CSS, encoding="utf-8") as handle:
            self.css = handle.read()

    def test_no_tailwind_cdn(self):
        self.assertNotIn("cdn.tailwindcss.com", self.source)
        self.assertGreater(self.source.count('href="/static/adre.css"'), 5)

    def test_every_class_used_is_styled(self):
        # Classes defined in the page's own <style> blocks, e.g. ".glass-btn {".
        custom = set(re.findall(r"\.([a-zA-Z][\w-]*)", "".join(re.findall(r"<style>(.*?)</style>", self.source, re.S))))
        missing = set()
        for value in re.findall(r'class="([^"{}]*)"', self.source):
            for token in value.split():
                if re.search(r"[^\w:/\[\].%#-]", token) or not re.search(r"[a-z]", token):
                    continue  # built by script code, e.g. class="' + kind + '"
                if token in custom or "." + css_escape(token) in self.css:
                    continue
                # Hooks for scripts/tests (no styling) and the severity/status families defined in <style>.
                if re.match(r"(severity-|status-|severity-edge-|is-|js-|accept-details|progress-stage|issue-card|source-btn|folder-entry|layer-a$|open-project|repo-picker-item|select-folder)", token):
                    continue
                missing.add(token)
        self.assertEqual(sorted(missing), [], "Rebuild the stylesheet with scripts/build-css.sh")

    def test_pyproject_ships_the_stylesheet(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
            self.assertIn('adre = ["static/*.css"]', handle.read())


@unittest.skipUnless(__import__("importlib").util.find_spec("fastapi"), "web UI tests need fastapi")
class StylesheetRouteTests(unittest.TestCase):
    def test_stylesheet_is_served(self):
        import adre.web as web
        from tests.test_web import request

        status, headers, body = request(web.app, "GET", "/static/adre.css")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/css"))
        self.assertIn("tailwindcss", body)


if __name__ == "__main__":
    unittest.main()
