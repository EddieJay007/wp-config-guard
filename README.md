# WP Config Guard

A small, dependency-free Python CLI for read-only, offline review of common
WordPress configuration settings. Designed for independent developers,
agencies, and maintainers who want a repeatable pre-deployment checklist
without uploading their configuration or secrets to a third-party service.

**Status: early-stage (v0.1.0).** Feedback and contributions are welcome.

## Why this exists

Configuration reviews often rely on manual checks that are easy to miss
between projects. WP Config Guard turns a small set of documented WordPress
hardening considerations into reproducible findings, with actionable
recommendations and a machine-readable report suitable for CI.

- Reads a local config file; never executes PHP, modifies settings, or connects to a website.
- Does not include secret values, config excerpts, or local paths in scan reports.
- Separates explicit concerning settings from uncertain or dynamic ones.
- Supports production and development profiles, JSON output, and exit-code gates.
- Uses Python 3.9+ standard library; no runtime dependencies.

## Quick start

Clone and run (no installation required):

```sh
git clone https://github.com/EddieJay007/wp-config-guard.git
cd wp-config-guard
python3 wp_config_guard.py examples/wp-config-risky.php --fail-on none
```

Audit a configuration you own or are authorized to review:

```sh
python3 wp_config_guard.py /path/to/wordpress/wp-config.php
python3 wp_config_guard.py /path/to/wordpress --format json --fail-on medium > audit-report.json
python3 wp_config_guard.py ./local/wp-config.php --profile development
```

Optional local installation: `python3 -m pip install .` then use the
`wp-config-guard` command. This project is not currently published on PyPI.

Example finding (line numbers refer to the local configuration):

```text
WARN   [high  ] WPG002 Browser error display (line 3, 5)
  When debugging is enabled, set WP_DEBUG_DISPLAY to false; verify server error display separately.
```

### Rules

| ID | Setting reviewed | Priority |
|---|---|---|
| WPG001 | Production debug mode | Medium |
| WPG002 | Debug error display in a browser | High |
| WPG003 | Debug logging and log location | Medium |
| WPG004 | Dashboard plugin/theme file editing | Medium |
| WPG005 | Explicit admin HTTPS policy | Medium (manual review if not explicit) |
| WPG006 | Key/salt sample or empty placeholders | High |
| WPG007 | Repeated literal authentication key/salt values | Medium |
| WPG008 | Blank or sample database password | High |
| WPG009 | Local POSIX file permission exposure | Medium |
| WPG010 | Repeated configuration definitions | Low (manual review) |

A finding has one of four statuses: **warn** (an explicit local concern),
**review** (insufficient static evidence or manual verification required),
**pass** (this limited check found no explicit concern), or **skip** (not
applicable to the selected profile/platform). Severity describes review
priority, not a CVSS score.

### Exit codes and JSON contract

- 0: completed, no warnings at or above the selected threshold.
- 1: one or more warnings at or above `--fail-on` (default: high).
- 2: invalid arguments, unsupported/oversized input, or a read error.

`--fail-on none` disables warning-based failure. Review findings never cause
exit 1; a CI gate is not a substitute for addressing reviews.

JSON includes `schema_version`, `tool_version`, `profile`, `summary` counts,
and `findings` with stable rule IDs, severity, status, title, recommendation,
and source line numbers. Reports intentionally omit the audited path and
configuration values.

### Limits

The scanner examines ordinary literal PHP `define()` statements. It is not
a PHP parser or runtime interpreter: scopes, conditionals, included files,
environment variables, expression evaluation, deployment configuration and
server settings may change actual behavior. Duplicate or unsupported values
are treated as review where detected. The tool cannot determine whether a
site is vulnerable, whether HTTPS works, whether a deployed file is exposed
over HTTP, or whether credentials are strong. Local permissions may differ
from the hosting server. Use authorized files only and make backups before
changing configuration. Keep any reports private when appropriate.

## Development

```sh
python3 -m unittest discover -s tests -v
```

The examples are synthetic configurations, not real deployment files.
See [CONTRIBUTING.md](CONTRIBUTING.md) for how to suggest a rule or submit a fix.
See [SECURITY.md](SECURITY.md) for reporting security issues.

## References

Rules are informed by the WordPress documentation:

- [Hardening WordPress](https://developer.wordpress.org/advanced-administration/security/hardening/)
- [Editing wp-config.php](https://developer.wordpress.org/advanced-administration/wordpress/wp-config/)
- [Debugging in WordPress](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/)

## Roadmap

- More parser edge cases and synthetic deployment fixtures.
- Configurable policies with project-specific rule severities.
- Additional report formats and integrations with deployment pipelines.
- Contributor feedback to refine false positives and documentation.

## License

MIT. Not affiliated with or endorsed by WordPress or the WordPress Foundation.
