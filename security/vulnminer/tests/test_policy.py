"""Regresiones del modelo legado y de la política de integración."""

import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from vulnminer.cli import main
from vulnminer.scanner import extract_evidence_signals, verified_configuration


class PolicyTests(unittest.TestCase):
    def test_regular_expression_is_not_process_evidence(self):
        signals = extract_evidence_signals("const match = /^Bearer (.+)$/.exec(value);")
        self.assertFalse(any("sistema operativo" in signal for signal in signals))
        signals = extract_evidence_signals("subprocess.run(['fixed-command'], check=True)")
        self.assertTrue(any("sistema operativo" in signal for signal in signals))

    def test_policy_uses_parsed_values_and_context(self):
        compose = Path("compose.yaml")
        self.assertIsNotNone(verified_configuration(
            "services:\n  worker:\n    privileged: true\n", compose
        ))
        self.assertIsNotNone(verified_configuration(
            "services:\n  worker:\n    privileged: 'true'\n", compose
        ))
        for neutral in (
            "services:\n  worker:\n    privileged: false\n",
            "# privileged: true\nnotes: 'privileged: true'\n",
            "services:\n  worker:\n    privileged: 'false'\n",
        ):
            self.assertIsNone(verified_configuration(neutral, compose))
        self.assertIsNone(verified_configuration('cors: {origins: ["*"], debug: false}', Path("config.yaml")))

    def test_cli_distinguishes_review_from_blocking_and_error(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "src"
            target.mkdir()
            output = Path(directory) / "reports"
            args = ["scan", str(target), "--ci", "--policy-gate", "--redact-source",
                    "--format", "json,html", "--output", str(output)]
            (target / "bearer.ts").write_text(
                "export function bearer(value?: string): string {\n"
                "  const match = /^Bearer ([^\\s]{1,4096})$/i.exec(value ?? '');\n"
                "  if (!match) throw new Error('Missing Bearer token');\n"
                "  return match[1];\n}\n", encoding="utf-8"
            )
            result = runner.invoke(main, args)
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(report["overall_result"], "REVIEW_REQUIRED")
            self.assertGreater(report["summary"]["potential_findings"], 0)
            self.assertEqual(report["summary"]["blocking_findings"], 0)
            self.assertNotIn("<pre><code></code></pre>", (output / "analisis.html").read_text(encoding="utf-8"))
            (target / "application.yaml").write_text('cors: {origins: ["*"], debug: true}', encoding="utf-8")
            result = runner.invoke(main, args)
            self.assertEqual(result.exit_code, 1, result.output)
            report = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(report["overall_result"], "FAILED")
            self.assertEqual(report["summary"]["blocking_findings"], 1)
            broken_model = Path(directory) / "broken.gz"
            broken_model.write_bytes(b"not a model")
            self.assertEqual(runner.invoke(main, [*args, "--model", str(broken_model)]).exit_code, 2)

    def test_notifier_restricts_api_to_expected_repo_and_endpoints(self):
        path = Path(__file__).resolve().parents[3] / "scripts/notify-devsecops.py"
        github = runpy.run_path(str(path))["github"]
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/project", "GH_TOKEN": "fixture"}):
            with patch("urllib.request.urlopen") as request:
                for invalid in ("/repos/owner/other/pulls/12", "/repos/owner/project/issues/12",
                                "/repos/owner/project/pulls/../issues", "/repos/owner/project/pulls/12?extra=true"):
                    with self.assertRaises(ValueError):
                        github(invalid)
                request.assert_not_called()
                request.return_value.__enter__.return_value.read.return_value = b"{}"
                self.assertEqual(github("/repos/owner/project/pulls/12/reviews/7"), b"{}")


if __name__ == "__main__":
    unittest.main()
