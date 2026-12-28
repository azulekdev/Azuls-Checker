# Azuls Checker — Static JAR / DLL / EXE Malware Scanner

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![No install required](https://img.shields.io/badge/install-none%20required-brightgreen.svg)]()
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

<img width="820" height="570" alt="demo" src="https://github.com/user-attachments/assets/a405e611-2faa-4e9a-b4cc-1aff98d692a8" />
> A drag-and-drop static-analysis scanner that **never executes or loads** the target file. It reads file structure only — ZIP/JAR entries, PE headers, imports, strings, code addresses — and reports concrete RAT / worm / trojan indicators.

![Azuls Checker screenshot — drag-and-drop scan results showing CLEAN / SUSPICIOUS / THREAT DETECTED verdicts](docs/demo.gif)

*(replace the image above with a real screenshot/GIF — see "Adding a demo" below)*

## Why

I kept running into sketchy `.jar`/`.dll` files I didn't fully trust before running — random tools, plugins, mod loaders, that kind of thing. Most AV tools either execute first and ask questions later, or are built for whole-system protection rather than "is this one file safe to run." Azuls Checker is a single-purpose tool: point it at one file, get a static verdict, never execute anything.

## What it detects

Threat verdicts are tuned for **near-zero false positives** — it only flags concrete indicators, not vibes:

- **Webhook URLs** — Discord / Slack / webhook.site / canarytokens (data exfiltration / C2)
- **Hardcoded public IP:port** — possible C2 beacon address (loopback/private IPs ignored)
- **Process-injection import combos** — `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, etc.
- **Download + execute APIs** — `URLDownloadToFile`, `WinExec`, `ShellExecute`, `CreateProcess`
- **Base64 blobs + networking APIs** — possible encoded payload/shellcode

URLs, domains, and keywords are shown for transparency but **do not** trigger a threat verdict on their own — this keeps clean system files like `kernel32.dll` from being flagged.

## Supported files

`.jar`, `.zip`, `.dll`, `.exe` (and any file via generic string scan)

## Quick start

Requires Python 3.8+. No installation needed:

```bash
python3 azuls_checker.py
```

Then:

1. Drag & drop files onto the drop zone, **or** click "Browse files"
2. Click "Scan selected"
3. Results show per-file: **CLEAN / SUSPICIOUS / THREAT DETECTED** plus each finding

Try it instantly on the included fixture:

```bash
python3 azuls_checker.py test_fixture.dll
```

## Running headless / in CI

<!-- Fill this in once a CLI flag exists — this is one of the highest-value things you can add.
Example target syntax:

    python3 azuls_checker.py --headless --fail-on=THREAT path/to/build/*.jar

Exits non-zero on THREAT DETECTED, so you can gate a CI pipeline on it. -->

A headless/CLI mode (no GUI, exit code reflects verdict) makes this usable as a CI gate — e.g. scanning build artifacts before they're published. If this doesn't exist yet, it's a great first contribution (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## How it works

- Pure static parsing — the target file is never run
- **JAR/ZIP**: lists entries, scans class/resource bytes for webhooks, URLs, IP:port, dangerous Java APIs
- **PE (DLL/EXE)**: parses DOS/NT headers, sections, import & export tables, extracts ASCII + UTF-16 strings, flags suspicious imports and strings

## Files in this repo

- `azuls_checker.py` — the scanner (single file, run with Python 3)
- `test_fixture.dll` — a demo file showing what gets flagged, so you can see it's not "everything is always clean"

## Note on accuracy

No scanner can guarantee 100% detection. This tool is biased toward **zero false positives**: it only flags concrete indicators (webhooks, public C2 addresses, injection imports). Sophisticated malware that uses none of those may be missed, but clean files will almost never be wrongly accused.

## Contributing

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Good first areas: headless/CLI mode, more import-table signatures, additional file format support.

## License

[MIT](LICENSE) — or replace with whatever you've actually chosen; add a `LICENSE` file at the repo root if one isn't there yet, since many people won't use an unlicensed tool.
