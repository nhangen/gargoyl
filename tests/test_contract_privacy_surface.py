"""Pin the README privacy bullet to the contract's prohibited data classes.

Issue #121: the README "Safety and privacy" bullet is only pinned by a
whole-file digest (tools/ci_preflight.py, tests/test_ci_workflow.py), so a
re-pin would silently accept any wording. That is how #102 happened -- the
bullet drifted from docs/contract.md and nothing noticed.

This test reads the prohibited data classes straight out of docs/contract.md
(the "Classes of data" sentence) and asserts each one appears in the README
privacy bullet. It also asserts the bullet does not claim a "by default"
opt-out, because the contract rejects these classes unconditionally.

The site (site/src/index.html, site/src/docs/index.html) carries the same
drift; the issue notes it should be covered by the same check. Those pages
omit some classes (e.g. hostnames, API keys, operational detail, error text,
raw command output) and are tracked as a known gap rather than asserted here,
so this test stays focused on the README bullet the issue pins.
"""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# docs/contract.md: the prohibited classes live on the "Classes of data"
# sentence (lines 39-41); the "No model name ... is allowed" sentence
# (lines 22-23) names the related sensitive/prohibited classes.
CONTRACT_REL_PATH = Path("docs") / "contract.md"
README_REL_PATH = Path("README.md")


def _read_lines(rel_path):
    path = REPO_ROOT / rel_path
    assert path.is_file(), f"{rel_path} must exist"
    return path.read_text(encoding="utf-8").splitlines()


def _contract_prohibited_classes():
    """Extract the prohibited data classes from docs/contract.md.

    The "Classes of data" sentence names them:
        prohibited = prompts, completions, credentials/API keys, raw logs,
        customer identifiers and IP addresses.
    We pull everything after "prohibited =" up to the terminal period, then
    split on commas, "and", and "/". Sourcing the list from the contract
    (rather than hard-coding it) means a contract change is picked up.
    """
    lines = _read_lines(CONTRACT_REL_PATH)
    text = re.sub(r"\s+", " ", " ".join(lines))
    match = re.search(r"prohibited\s*=\s*(.*?)[.;]", text)
    assert match, "docs/contract.md must name a 'prohibited =' clause"
    clause = match.group(1)
    tokens = [t.strip() for t in re.split(r"\s*(?:,|and|/)\s*", clause) if t.strip()]
    assert tokens, "prohibited clause must name at least one data class"
    return tokens


def _readme_privacy_bullet():
    """Return the first bullet under the '## Safety and privacy' heading.

    The bullet is a single list item that may wrap across indented
    continuation lines (e.g. "customer\nidentifiers"). We collect the item
    plus its continuations and normalize whitespace so the membership check
    is not defeated by a line break.
    """
    lines = _read_lines(README_REL_PATH)
    try:
        idx = next(
            i for i, line in enumerate(lines)
            if line.strip() == "## Safety and privacy"
        )
    except StopIteration:
        raise AssertionError("README.md must contain a '## Safety and privacy' heading")
    j = idx + 1
    while j < len(lines) and lines[j].strip() == "":
        j += 1
    assert lines[j].startswith("- "), (
        f"README.md: expected the first bullet after '## Safety and privacy' "
        f"at line {j + 1}: {lines[j]!r}"
    )
    bullet_lines = [lines[j]]
    j += 1
    while j < len(lines):
        line = lines[j]
        if line.startswith("- ") or line.startswith("#"):
            break
        if line.strip() == "":
            break
        bullet_lines.append(line)
        j += 1
    return re.sub(r"\s+", " ", " ".join(bullet_lines)).strip()


class ContractPrivacySurfaceTests(unittest.TestCase):
    def test_contract_names_prohibited_classes(self):
        classes = _contract_prohibited_classes()
        # Sanity: the contract must actually name the known prohibited set, so
        # that the README assertions below are meaningful.
        expected = {
            "prompts",
            "completions",
            "credentials",
            "api keys",
            "raw logs",
            "customer identifiers",
            "ip addresses",
        }
        self.assertEqual(
            {c.lower() for c in classes},
            expected,
            "docs/contract.md prohibited set changed; update the expected set "
            "and the README bullet to match",
        )

    def test_readme_bullet_names_every_contract_prohibited_class(self):
        bullet = _readme_privacy_bullet()
        for name in _contract_prohibited_classes():
            with self.subTest(data_class=name):
                self.assertIn(
                    name.lower(),
                    bullet.lower(),
                    f"README 'Safety and privacy' bullet must name prohibited "
                    f"class '{name}' from docs/contract.md",
                )

    def test_readme_bullet_does_not_claim_by_default(self):
        bullet = _readme_privacy_bullet()
        self.assertNotIn(
            "by default",
            bullet.lower(),
            "README privacy bullet must not claim a 'by default' opt-out; "
            "the contract rejects prohibited classes unconditionally",
        )


if __name__ == "__main__":
    unittest.main()
