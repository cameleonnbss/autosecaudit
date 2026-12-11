## AutoSecAudit 1.0.0 — Windows standalone build

One file, no Python install, no `pip`, no dependencies to fetch:

- **`AutoSecAudit.exe`** — one-file Windows x64 executable (Python runtime,
  `requests`, `urllib3`, `PyYAML`, `Jinja2`, `dnspython`, `colorama`,
  `config.yaml`, `config/rules.yaml` and the full `wordlists` tree embedded).
- **`SHA256SUMS.txt`** — SHA-256 of the executable.

### Run it

```powershell
AutoSecAudit.exe --help
AutoSecAudit.exe --list-modules
```

The executable creates its working folders **next to itself** on first run:
`authorizations/` (signed records, key, audit log), `logs/` and `reports/`.
Keep the `.exe` in a folder you can write to (for example `%USERPROFILE%\AutoSecAudit`,
not `C:\Program Files`).

### Scan your own site

```powershell
AutoSecAudit.exe --authorize https://staging.example.com --operator "You" --attest "I own this host and authorize the test"
AutoSecAudit.exe https://staging.example.com --mode standard --yes
```

The authorization record is required. No flag bypasses it, and every request
outside the authorized host is refused before it leaves the machine.

### Notes

- Windows SmartScreen may warn because the file is not code-signed. Choose
  *More info → Run anyway*, or verify the SHA-256 against `SHA256SUMS.txt`.
- No external programs are needed: nothing shells out to `whois`, `nmap`,
  `openssl` or `curl`. DNS lookups use `dnspython`, HTTP uses `requests`.
- Internet access is required for most checks (DNS, HTTP, OSINT/RDAP).
- Source build: `packaging/build_windows.bat`, or
  `pyinstaller packaging/autosecaudit.spec --clean --noconfirm`.

**Authorized testing only.** Use it on systems you own or have written
permission to test. See `DISCLAIMER.md` and `LICENSE` (MIT).
