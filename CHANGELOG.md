# Changelog

Notable changes to **AutoSecAudit**. Format based on
[Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [1.0.0] — 2026-12-11

First packaged release: a single-file Windows executable with every runtime
dependency and data file embedded.

### Added

- **Standalone Windows build** — `dist/AutoSecAudit.exe` is built by
  `packaging/autosecaudit.spec` (PyInstaller one-file mode). Python, `requests`,
  `urllib3`, `PyYAML`, `Jinja2`, `dnspython`, `colorama`, `config.yaml`,
  `config/rules.yaml` and the `wordlists` tree are inside the executable.
  No Python installation is required on the target machine.
- **Release automation** — `.github/workflows/release-windows.yml` runs the test
  suite, builds the executable on `windows-latest`, smoke-tests
  `--list-modules` / `--help`, writes `SHA256SUMS.txt` and publishes both files
  to a GitHub release (tag push `v*` or manual dispatch).
- `packaging/build_windows.bat` — one-click local Windows build.
- `modules/paths.py` — frozen-build aware filesystem layout.

### Changed

- `config.yaml`, `config/rules.yaml` and `wordlists/` are read from the bundle
  root (`sys._MEIPASS` in a frozen build).
- `authorizations/`, `logs/` and `reports/` are written next to the executable,
  so authorization records and the signing key survive between runs. In a
  frozen build the process changes to the executable folder at startup.
- `README.md` documents the download, the first run, SmartScreen and the
  self-build steps.

### Verified

- Full suite: `python -m unittest discover -s tests -t .`
- Frozen build smoke test: `AutoSecAudit --list-modules` and `--help` run
  without the repository present.

## Earlier versions

Before 1.0.0 the project was source-only. It already included: signed per-host
authorization records and audit trail, scope-enforced HTTP client, 80+ detection
modules, adaptive rules engine, safe PoC confirmation (`--exploit`), controlled
brute force (`--brute-force`), HTML/JSON/Markdown/SARIF reports, baseline and
`--fail-on` CI gates, `--dry-run` offline plan, `--only` / `--skip` /
`--max-requests`, and the animated ASCII interface.
