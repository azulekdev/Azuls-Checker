# Security Policy

Azuls Checker parses **untrusted files** (ZIPs, JARs, PE executables, class files). That makes the scanner itself a place where security bugs can live, and we take reports seriously.

## Supported versions

| Version | Supported |
|---------|-----------|
| 2.x     | ✅ Security fixes |
| 1.x     | ❌ Please upgrade |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private reporting instead:

1. Go to the repository's **Security** tab
2. Click **Report a vulnerability**
3. Describe the problem and, if possible, include a minimal reproducer

If you can't use GitHub's private reporting, email **azulyt.biznes@gmail.com** with the subject `Azuls Checker security report`.

This is a small, maintainer-run project, so response times are best effort. You can expect an acknowledgement within about **7 days** and a status update after that. Please give us a reasonable window to ship a fix before disclosing publicly (we suggest **90 days**, sooner if a fix is released).

### What to include

- Azuls Checker version (`python azuls_checker.py --version`) and Python version / OS
- What happens and what you expected to happen
- Steps to reproduce, ideally with a **synthetic** file (see below)
- The impact as you understand it

## What counts as a security issue

These are in scope:

- **Code execution:** any way a scanned file can cause the scanner to execute code, load a library, or run a command. The tool's core promise is that it never executes or loads the target.
- **Crashes, hangs or runaway memory/CPU** triggered by a crafted file (zip bombs, deeply nested archives, malformed PE or class headers, catastrophic regex behaviour) that get past the built-in limits
- **Writing to disk** outside what the user explicitly asked for (the scanner reads archives in memory and should never extract files)
- **Bypassing safety limits** (decompression caps, nesting depth, entry limits)
- Vulnerabilities in how reports are rendered or saved (e.g. a crafted file name or string that breaks out of the report output or the GUI)
- Vulnerabilities in the optional `tkinterdnd2` integration as used by this project

## What does not count (use a normal issue instead)

- **False positives and false negatives.** A file that is wrongly flagged, or malware that reads as CLEAN, is a detection-quality bug. Please open a regular issue, since these help everyone. Azuls Checker is a static scanner and is explicitly **not** a guarantee that a file is safe.
- Feature requests, e.g. new archive formats or new detection rules
- Problems that require the attacker to already control your machine or modify `azuls_checker.py` itself
- Vulnerabilities in Python, Tk, or other third-party software, which should go to their own projects

## Testing safely

- ❌ **Do not attach live malware** to issues, pull requests or reports.
- ✅ Prefer **synthetic samples**: files that contain only the *strings* or *structure* a rule looks for (like the included `test_fixture.dll`), or a hash of a public sample that maintainers can look up themselves.
- If a reproducer has to be a crafted archive or PE (for example a parser crash), a small hand-built file with no malicious payload is ideal.
- Only test against files and systems you own or have permission to test.

## Disclosure

When a fix is ready we will:

1. Release a patched version and note it in the release notes
2. Credit you for the report, if you'd like to be credited
3. Publish a GitHub security advisory for anything with real impact

Good-faith research that follows this policy is welcome, and we won't pursue action against people who report issues responsibly.

Thank you for helping keep Azuls Checker and its users safe. 🛡️
