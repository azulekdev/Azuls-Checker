<img width="820" height="570" alt="demo" src="https://github.com/user-attachments/assets/a405e611-2faa-4e9a-b4cc-1aff98d692a8" />
# Azuls Checker — Static JAR / DLL / EXE Malware Scanner

A drag-and-drop static-analysis scanner. It **never executes or loads** the target
file — it only reads the file structure (ZIP/JAR entries, PE headers, imports,
strings, code addresses) and reports concrete RAT / worm / trojan indicators.

## What it detects (threat verdict, near-zero false positives)
- **Webhook URLs** — Discord / Slack / webhook.site / canarytokens (data exfiltration / C2)
- **Hardcoded public IP:port** — possible C2 beacon address (loopback/private IPs ignored)
- **Process-injection import combos** — `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, etc.
- **Download + execute APIs** — `URLDownloadToFile`, `WinExec`, `ShellExecute`, `CreateProcess`
- **Base64 blobs + networking APIs** — possible encoded payload/shellcode

URLs, domains, and keywords are shown for transparency but **do not** trigger a
threat verdict on their own (this keeps clean system files like `kernel32.dll`
from being flagged).

## Supported files
`.jar`, `.zip`, `.dll`, `.exe` (and any file via generic string scan)

## How to run
Requires Python 3. No installation needed:

```
python3 azuls_checker.py
```

Then:
- Drag & drop files onto the drop zone, **or** click "Browse files"
- Click "Scan selected"
- Results show per-file: **CLEAN / SUSPICIOUS / THREAT DETECTED** plus each finding

## How it works
- Pure static parsing — the suspicious file is never run
- JAR/ZIP: lists entries, scans class/resource bytes for webhooks, URLs, IP:port, dangerous Java APIs
- PE (DLL/EXE): parses DOS/NT headers, sections, import & export tables, extracts ASCII + UTF-16 strings, flags suspicious imports and strings

## Files in this folder
- `azul_checker.py` — the scanner (single file, run with Python 3)
- `test_fixture.dll` - a demo of WHAT is flagged to show not everything is always clean.
## Note on accuracy
No scanner can guarantee 100% detection. This tool is biased toward **zero false
positives**: it only flags concrete indicators (webhooks, public C2 addresses,
injection imports). Sophisticated malware that uses none of those may be missed,
but clean files will almost never be wrongly accused.
