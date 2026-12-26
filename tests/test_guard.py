import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import wp_config_guard as guard


def findings(report):
    return {item["id"]: item for item in report["findings"]}


class ParserTests(unittest.TestCase):
    def test_comments_strings_and_heredocs_are_ignored(self):
        parsed = guard.parse_settings("""<?php
        // define('WP_DEBUG', true);
        /* define('WP_DEBUG', true); */
        # define('WP_DEBUG', true);
        $msg = "define('WP_DEBUG', true);";
        $txt = <<<TEST
        define('WP_DEBUG', true);
        TEST;
        DEFINE('WP_DEBUG', false);
        """)
        self.assertEqual(len(parsed["WP_DEBUG"]), 1)
        self.assertEqual(parsed["WP_DEBUG"][0].value, "false")

    def test_dynamic_duplicate_and_methods(self):
        parsed = guard.parse_settings("""<?php
        $foo->define('WP_DEBUG', true);
        define('WP_DEBUG', getenv('DEBUG'));
        define('WP_DEBUG', false);
        """)
        self.assertEqual(len(parsed["WP_DEBUG"]), 2)
        self.assertEqual(parsed["WP_DEBUG"][0].kind, "dynamic")
        report = guard.assess(parsed, "production", None)
        self.assertEqual(report[0].status, "review")
        self.assertEqual(report[-1].status, "review")

    def test_interpolation_is_not_evaluated(self):
        parsed = guard.parse_settings('define("DB_PASSWORD", "$variable");')
        self.assertEqual(parsed["DB_PASSWORD"][0].kind, "dynamic")

    def test_literal_line_numbers(self):
        parsed = guard.parse_settings("\n\n define('WP_DEBUG', true);")
        self.assertEqual(parsed["WP_DEBUG"][0].line, 3)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "wp-config.php"

    def config(self, text):
        self.path.write_text("<?php\n" + text, encoding="utf-8")
        if os.name == "posix":
            self.path.chmod(0o600)
        return self.path

    def test_risky_debug_settings(self):
        f = findings(guard.audit(self.config(
            "define('WP_DEBUG', true); define('WP_DEBUG_LOG', true);")))
        self.assertEqual(f["WPG001"]["status"], "warn")
        self.assertEqual(f["WPG002"]["status"], "warn")
        self.assertEqual(f["WPG003"]["status"], "warn")

    def test_no_debug_display_when_debug_disabled(self):
        f = findings(guard.audit(self.config(
            "define('WP_DEBUG', false); define('WP_DEBUG_DISPLAY', true);")))
        self.assertEqual(f["WPG002"]["status"], "pass")

    def test_development_profile(self):
        f = findings(guard.audit(self.config("define('WP_DEBUG', true);"), "development"))
        self.assertEqual(f["WPG001"]["status"], "skip")
        self.assertEqual(f["WPG002"]["status"], "skip")

    def test_mods_disables_edit(self):
        f = findings(guard.audit(self.config("define('DISALLOW_FILE_MODS', true);")))
        self.assertEqual(f["WPG004"]["status"], "pass")

    def test_secret_redaction_and_duplicate_values(self):
        marker = "EXAMPLE-SECRET-NEVER-PRINT-THIS"
        report = guard.audit(self.config(
            f"define('AUTH_KEY', '{marker}'); define('AUTH_SALT', '{marker}');"
            "define('DB_PASSWORD', 'password_here');"))
        f = findings(report)
        self.assertEqual(f["WPG007"]["status"], "warn")
        self.assertEqual(f["WPG008"]["status"], "warn")
        self.assertNotIn(marker, json.dumps(report))
        self.assertNotIn(marker, guard.text_report(report))
        self.assertNotIn("password_here", json.dumps(report))
        self.assertNotIn(str(self.path), json.dumps(report))

    def test_placeholder_key(self):
        f = findings(guard.audit(self.config("define('AUTH_KEY', 'put your unique phrase here');")))
        self.assertEqual(f["WPG006"]["status"], "warn")

    def test_missing_keys_are_review_not_confirmed_weakness(self):
        f = findings(guard.audit(self.config("define('WP_DEBUG', false);")))
        self.assertEqual(f["WPG006"]["status"], "review")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_world_readable_config(self):
        self.config("")
        self.path.chmod(0o644)
        self.assertEqual(findings(guard.audit(self.path))["WPG009"]["status"], "warn")

    def test_accepts_wordpress_directory(self):
        self.config("")
        self.assertEqual(guard.audit(self.path.parent)["schema_version"], 1)

    def test_size_limit(self):
        self.path.write_bytes(b"<?php" + b"x" * guard.MAX_CONFIG_BYTES)
        with self.assertRaises(ValueError):
            guard.audit(self.path)

    def test_non_php_input(self):
        self.path.write_text("not PHP")
        with self.assertRaises(ValueError):
            guard.audit(self.path)

    def test_cli_json_and_exit_codes(self):
        self.config("define('WP_DEBUG', true);")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = guard.main([str(self.path), "--format", "json", "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["schema_version"], 1)
        with contextlib.redirect_stdout(io.StringIO()):
            code = guard.main([str(self.path), "--fail-on", "none"])
        self.assertEqual(code, 0)
        with contextlib.redirect_stderr(io.StringIO()):
            code = guard.main([str(self.path.parent / "absent")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
