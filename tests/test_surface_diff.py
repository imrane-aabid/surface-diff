import json
import pathlib
import unittest

from surface_diff import compute_diff, render_markdown


class TestSurfaceDiff(unittest.TestCase):
    def test_demo_diff_detects_subdomain_and_dmarc_change(self) -> None:
        root = pathlib.Path(__file__).resolve().parent.parent
        base = json.loads((root / "examples" / "baseline-demo.json").read_text(encoding="utf-8"))
        curr = json.loads((root / "examples" / "current-demo.json").read_text(encoding="utf-8"))

        diff = compute_diff(base, curr)
        self.assertEqual(diff["subdomains_added"], ["staging-test.exemple-lab.fr"])
        self.assertEqual(diff["subdomains_removed"], [])
        self.assertIn("DMARC", diff["dns_changes"])

        md = render_markdown(diff)
        self.assertIn("staging-test.exemple-lab.fr", md)
        self.assertIn("p=none", md)
        self.assertIn("p=reject", md)


if __name__ == "__main__":
    unittest.main()
