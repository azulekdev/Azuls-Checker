# Contributing to Azuls Checker

Thanks for considering a contribution — this project is small and welcomes help of any size, from typo fixes to new detection signatures.

## Ways to contribute

- **Report a false positive / false negative** — open an issue with the file type (don't attach actual malware; describe or attach a redacted/synthetic sample) and what was flagged or missed.
- **Add detection signatures** — new suspicious import combinations, known C2/webhook patterns, encoding schemes.
- **Add file format support** — e.g. `.msi`, `.apk`, `.elf`, Mach-O.
- **Add archive formats** — `.tar.gz`, `.7z`, `.rar` (ZIP/JAR are already scanned recursively).
- **Improve docs** — a clearer README, usage examples, or a demo GIF all count.

## Before you start on something big

For anything beyond a small fix, please open an issue first describing what you'd like to change, so we can align on approach before you put in the work.

## Development setup

```bash
git clone https://github.com/azulekdev/Azuls-Checker.git
cd Azuls-Checker
python3 azuls_checker.py test_fixture.dll
python -m unittest discover -s tests -v   # run before opening a PR
```

No dependencies beyond the Python 3 standard library are required at this time. If your change adds a dependency, please justify it in the PR description — this project aims to stay install-free where possible.

## Submitting a change

1. Fork the repo and create a branch from `main`.
2. Make your change. Keep the "near-zero false positives" philosophy in mind — new signatures should flag *concrete* indicators, not generic heuristics that could catch clean files.
3. Run the test suite, and add a test for your rule — ideally one that triggers it *and* one that shows a similar clean file doesn't.
4. Open a pull request describing what changed and why.

## Code of conduct

Be respectful. Assume good faith. This is a security tool used to help people — keep contributions focused on that goal.
