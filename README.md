# Azuls Checker — Static JAR / DLL / EXE Malware Scanner

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![No install required](https://img.shields.io/badge/install-none%20required-brightgreen.svg)]()
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

> A drag-and-drop static-analysis scanner that **never executes or loads** the target file. It reads file structure only — ZIP/JAR entries, PE headers, imports, strings, code addresses — and reports concrete RAT / worm / trojan indicators.

<img width="820" height="570" alt="demo" src="https://github.com/user-attachments/assets/a405e611-2faa-4e9a-b4cc-1aff98d692a8" />

## Why

I kept running into sketchy `.jar`/`.dll` files I didn't fully trust before running — random tools, plugins, mod loaders, that kind of thing. Most AV tools either execute first and ask questions later, or are built for whole-system protection rather than "is this one file safe to run." Azuls Checker is a single-purpose tool: point it at one file, get a static verdict, never execute anything.

## What it detects

Threat verdicts are tuned for **near-zero false positives** — only concrete indicators can produce `THREAT DETECTED`:

- **Hardcoded webhooks** — full Discord / Slack / Telegram-bot URLs with an embedded token (plain `discord.gg` invites and docs are ignored)
- **Hardcoded public IP:port** and **URLs pointing at raw public IPs** — possible C2 (loopback, LAN, documentation ranges and public DNS servers are ignored)
- **Process-injection import chains** — alloc + write + remote-execute (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, NT-API variants, process hollowing). A partial chain is only informational.
- **Stealer pattern** — paths of 2+ credential stores in one file (Discord `leveldb`, browser profiles, crypto wallets, Telegram, Steam, Minecraft launcher accounts)
- **Encoded payloads** — a base64-encoded EXE hidden in any text/class/exe, PowerShell `-enc` commands, `certutil -urlcache`, `bitsadmin /transfer`, `mshta http://...`
- **Archive tricks** — Zip Slip paths (`../`), executables disguised as images/text, deceptive double extensions (`invoice.pdf.exe`), password-protected executables, zip bombs

`SUSPICIOUS` (worth a manual look, never a hard verdict): download-then-execute import pairs, packed-looking executables, Java code that runs shell commands / loads classes / captures the screen *and* talks to the network, dynamic-DNS/tunnel hosts, payload-hosting URLs.

Everything else (URLs, domains, networking imports, `Runtime.exec` on its own...) is shown for transparency but **never changes the verdict**. Classes belonging to bundled libraries (libby, bStats, Kyori, OkHttp, Netty, ...) are ignored by the behaviour rules, so ordinary plugins aren't flagged for what their dependencies do.

## Supported files

`.jar`, `.zip`, `.dll`, `.exe` (+ `.sys .scr .ocx .class .war ...`). Files are identified by **content**, not extension.

**Archives are scanned recursively**: every EXE/DLL inside a ZIP/JAR gets a full PE analysis, nested archives are opened (depth-limited), and the report shows which entry each finding came from. Decompression is capped so zip bombs can't hurt the scanner.

## Quick start

Requires Python 3.8+. The scanner itself has no dependencies:

```bash
python3 azuls_checker.py                 # open the GUI
python3 azuls_checker.py test_fixture.dll   # scan from the command line
```

GUI: drag & drop files **or folders** (or click Browse / Add folder), click **Scan selected**, read the colour-coded verdict per file, optionally **Save report** (.txt or .json).

Drag & drop is optional and needs one package: `pip install tkinterdnd2`. Without it the GUI still works, you just click instead of dropping.

## Running headless / in CI

```bash
python3 azuls_checker.py build/libs/*.jar dist/          # files and/or folders (recursive)
python3 azuls_checker.py app.zip --json > report.json
python3 azuls_checker.py app.zip --fail-on suspicious
```

| Exit code | Meaning |
|---|---|
| 0 | clean |
| 1 | suspicious (only with `--fail-on suspicious`) |
| 2 | threat detected |
| 3 | nothing could be scanned |

## How it works

- Pure static parsing — the target is never run, loaded or extracted to disk
- **PE (DLL/EXE)**: DOS/NT headers (PE32 and PE32+), sections, import/export tables, overlay (Authenticode signatures excluded), embedded PE images, packer/entropy heuristics, ASCII + UTF-16 strings
- **JAR/ZIP**: every entry is sniffed by magic bytes; EXEs/archives become child scans, `.class` files are parsed through their constant pool (so detection matches real method references, not random substrings), text entries are string-scanned. Documentation files (README, LICENSE, ...) are scanned with downgraded severities.
- Every file is hashed (SHA-256) so results can be looked up on VirusTotal

## Files in this repo

- `azuls_checker.py` — the scanner (single file, standard library only)
- `test_fixture.dll` — a demo file showing what gets flagged
- `tests/test_scanner.py` — regression tests: `python -m unittest discover -s tests -v`

## Note on accuracy

No scanner can guarantee 100% detection. This tool is biased toward **zero false positives**: it only flags concrete indicators (webhooks, public C2 addresses, injection imports). Sophisticated malware that uses none of those may be missed, but clean files will almost never be wrongly accused.

## Contributing

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Good first areas: more detection rules, `.tar.gz` / `.7z` / `.rar` support, delay-load imports, an allowlist file for your own trusted domains/libraries.

## License

[MIT](LICENSE)
