#!/usr/bin/env python3
import json
import subprocess
import sys
import unittest
from pathlib import Path

GENERATOR = Path(__file__).with_name("render-macos-safari-declaration.py")
TEAM = "ABCDEF1234"
BUNDLE = f"ai.milvago.community.safari-extension ({TEAM})"


def render(services):
    return subprocess.run(
        [sys.executable, "-I", str(GENERATOR), "--edition", "community", "--team-id", TEAM],
        input=json.dumps({"config": {"services": services}}),
        capture_output=True, text=True, check=False,
    )


def service(*domains, enabled=True):
    return {"enabled": enabled, "domains": list(domains)}


class SafariDeclarationTest(unittest.TestCase):
    def test_only_enabled_domains_and_stable_token(self):
        first = json.loads(render([service("one.test", "two.test"), service("off.test", enabled=False)]).stdout)
        reordered = json.loads(render([service("two.test"), service("one.test", "two.test")]).stdout)
        self.assertEqual(first, reordered)
        self.assertEqual(first["Payload"]["ManagedExtensions"], {
            BUNDLE: {"State": "AlwaysOn", "AllowedDomains": ["one.test", "two.test"], "DeniedDomains": ["*"]}
        })
        empty = json.loads(render([service("one.test", enabled=False)]).stdout)
        self.assertEqual(empty["Identifier"], first["Identifier"])
        self.assertNotEqual(empty["ServerToken"], first["ServerToken"])
        self.assertEqual(empty["Payload"]["ManagedExtensions"][BUNDLE]["AllowedDomains"], [])

    def test_refuses_ambiguous_settings_without_partial_output(self):
        for raw in [
            '{"config":{"services":[{"enabled":false,"enabled":true,"domains":["one.test"]}]}}',
            '{"config":{"services":[],"services":[]}}',
            '{"config":{"services":[]},"config":{"services":[]}}',
            '{"revision":NaN,"config":{"services":[]}}',
            '{"config":{"services":[]}} trailing',
            '[' * 1200 + ']' * 1200,
        ]:
            with self.subTest(raw=raw[:90]):
                result = subprocess.run(
                    [sys.executable, "-IB", str(GENERATOR), "--edition", "commercial", "--team-id", TEAM],
                    input=raw, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("one.test", result.stderr)

    def test_invalid_service_does_not_emit_a_partial_declaration(self):
        for invalid in ["*", "*.one.test", "one.test:443", "https://one.test", "one..test", {}, None]:
            with self.subTest(invalid=invalid):
                result = render([service("valid.test"), service(invalid)])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
