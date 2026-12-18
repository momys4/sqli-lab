# Contributing

Thanks for considering a contribution to `sqli2.py`!

> **Authorized use only.** This project is for lab environments, CTFs, and
> systems you have written permission to test. Do not open issues or PRs
> asking for help attacking a target you do not own or have permission to test.

## Ways to contribute

- Report bugs (crashes, wrong output, broken parsing, etc.)
- Suggest features or new modes
- Improve detection payloads / DBMS support (`mysql`, `postgres`, `mssql`, `sqlite`)
- Improve documentation and examples
- Send fixes via pull request

## Workflow

1. Fork the repository.
2. Create a branch from `main`:
   ```bash
   git checkout -b fix/short-description
   ```
3. Make your change in small, focused commits.
4. Verify it works (see below).
5. Push to your fork and open a Pull Request against `main`.

Keep one logical change per PR. If you touch CLI options, update both
`build_parser()` in `sqli2.py` and `README.md`.

## Local setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install requests
```

## Testing before submitting

At minimum, make sure the file compiles and the CLI still works:

```bash
python3 -m py_compile sqli2.py
python3 sqli2.py --help
python3 sqli2.py --version
```

If you can, test your change against a local intentionally vulnerable lab
(e.g. DVWA, Juice Shop, sqli-labs) or a local mock HTTP server. Never test
against third-party systems.

## Commit messages

Use a short imperative summary, optionally with a scope, for example:

```
detect: add sqlite error signature
dump: handle empty result rows
docs: add blind channel example
```

## What to include in a PR

- What changed and why
- Which mode(s) or option(s) are affected
- How you tested it (commands / lab setup)
- Screenshots or sample output when the change affects output or help text

## Code style

- Python standard library + `requests` only (avoid new dependencies unless discussed).
- Match the existing style in `sqli2.py` (4-space indent, small functions, clear names).
- Keep user-facing text in English (README and CLI help).
- Do not add comments explaining obvious code unless needed for a tricky part.
- Never commit secrets, tokens, session files, or target data.

## Reporting security concerns

This is a security tool. If you find a bug in the tool itself, feel free to open
an issue. If you find a vulnerability in third-party software, report it to that
project's maintainers — not here.
