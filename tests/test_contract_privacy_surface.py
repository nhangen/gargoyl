"""Check the public telemetry privacy statements against the wire contract."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SURFACES = {
    "README.md": r"(?ms)^## Safety and privacy\s*^- (.*?)(?=^\s*- )",
    "site/src/index.html": r"<h3>Privacy by design</h3>\s*<p>(.*?)</p>",
    "site/src/docs/index.html": r'<h2 id="privacy-title">[^<]+</h2>\s*<p>(.*?)</p>',
}


def contract_data_classes():
    contract = " ".join((ROOT / "docs/contract.md").read_text(encoding="utf-8").split())
    clauses = (
        r"\. No ([^.]+?) is allowed\.",
        r"sensitive = (.+?) \(not accepted in this contract\)",
        r"prohibited = (.+?)\.",
    )
    variants = {
        "model name": "model names",
        "hostname": "hostnames",
        "customer identifier": "customer identifiers",
        "arbitrary string": "arbitrary strings",
        "address": "addresses",
    }
    names = set()
    for clause in clauses:
        match = re.search(clause, contract)
        if not match:
            raise AssertionError(f"Contract data-class clause missing: {clause}")
        for label in re.split(r"\s*(?:,|/|\band\b|\bor\b)\s*", match[1].lower()):
            if label:
                names.add(variants.get(label, label))
    return names


class ContractPrivacySurfaceTests(unittest.TestCase):
    def test_privacy_statements_cover_contract_data_classes(self):
        names = contract_data_classes()
        for path, pattern in SURFACES.items():
            source = (ROOT / path).read_text(encoding="utf-8")
            with self.subTest(path=path):
                match = re.search(pattern, source, flags=re.DOTALL)
                self.assertIsNotNone(match, "Privacy statement is missing")
                statement = " ".join(match[1].lower().split())
                self.assertNotIn("by default", statement)
                missing = sorted(
                    name for name in names
                    if not re.search(
                        (r"(?<!ip )" if name == "addresses" else "")
                        + r"\b" + re.escape(name) + r"\b",
                        statement,
                    )
                )
                self.assertEqual(missing, [], "Privacy statement omits contract data classes")
