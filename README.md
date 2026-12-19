<p align="center">
  <img src="assets/banner.png" alt="SQLMaling Cunguk banner" width="100%">
</p>

# sqli2.py

Advanced SQL injection toolkit for **labs / targets you are authorized to test**: log in to a form with CSRF token handling, detect vulnerable parameters, enumerate tables/columns, and dump tables to CSV (streaming & resumable).

> ⚠️ **Legal.** Use only in lab environments, CTFs, or systems you have written permission to test. Misuse is your own responsibility.

## Requirements

- Python 3.8+
- [`requests`](https://pypi.org/project/requests/)

## Installation

```bash
git clone <repo-url> sqli-lab
cd sqli-lab
python3 -m venv venv
source venv/bin/activate
pip install requests
```

Or use the existing venv:

```bash
./venv/bin/python sqli2.py --help
```

## Quick usage

```bash
python3 sqli2.py <mode> -u URL [options]
```

Show all options and available modes:

```bash
python3 sqli2.py --help
```

### Modes

| Mode      | Description                                         | Required                       |
|-----------|-----------------------------------------------------|--------------------------------|
| `auth`    | Log in + handle CSRF, save session                  | `-u`, `--user`, `--pass`       |
| `detect`  | Check for vulnerable params (error/boolean/time)    | `-u`, `-p`                     |
| `columns` | Count columns for UNION                             | `-u`, `-p`                     |
| `union`   | Extract a single query via UNION                    | `-u`, `-p`                     |
| `blind`   | Extract a single query via boolean blind            | `-u`, `-p`, `--db`             |
| `time`    | Extract a single query via time blind               | `-u`, `-p`, `--db`             |
| `fuzz`    | Fuzz login bypass payloads                          | `-u`, `-f`                     |
| `tables`  | Enumerate table names                               | `-u`, `-p`                     |
| `cols`    | Enumerate column names of a table                   | `-u`, `-p`, `-t`               |
| `dump`    | Dump a table to CSV (streaming, resumable)          | `-u`, `-p`, `-t`               |

### Key options

| Option | Description |
|--------|-------------|
| `-u, --url URL` | Target URL |
| `-p, --param PARAM` | Parameter to inject |
| `-m, --method GET\|POST` | HTTP method (default `GET`) |
| `-d, --data K=V` | Extra data (repeatable) |
| `-f, --field FIELD` | Login form field for `fuzz` (repeatable) |
| `--user`, `--pass` | Login credentials (`auth`) |
| `--user-field`, `--pass-field` | Login form field names (default `username` / `password`) |
| `--success-sig STR` | String that marks a successful login |
| `--save-session FILE` / `--load-session FILE` | Save / load session (cookies + tokens) |
| `--cookie`, `--header 'K: V'` | Manual cookie/header |
| `--token-url`, `--token-refresh` | Refresh CSRF token on every request |
| `--db mysql\|postgres\|mssql\|sqlite` | Target DBMS (default `mysql`) |
| `--channel union\|blind\|time` | Extraction channel (default `blind`) |
| `--comment STR` | SQL closing comment (default `-- -`) |
| `-P, --prefix STR` | SQL breakout prefix after numeric seed, e.g. `'` (default auto-detect) |
| `-c, --cols N` | Column count (skip probing) |
| `-t, --table TABLE` | Table name |
| `-C, --column COL` | Column to dump (repeatable) |
| `-q, --query SQL` | Scalar query (default `SELECT version()`) |
| `--limit`, `--offset` | Dump row limit & starting offset |
| `-o, --out FILE` | CSV output path |
| `--delay`, `--timeout` | Delay between requests & timeout |
| `--proxy`, `--no-verify` | Proxy & disable TLS verification |
| `--no-banner` | Hide the banner |

## Examples

```bash
# 1. Log in and save the session
python3 sqli2.py auth -u http://lab/login.php \
  --user admin --pass admin \
  --success-sig Dashboard --save-session s.json

# 2. Detect vulnerable parameters
python3 sqli2.py detect -u http://lab/item.php -p id

# 3. Enumerate tables & columns (using the saved session)
python3 sqli2.py tables -u http://lab/item.php -p id --load-session s.json
python3 sqli2.py cols   -u http://lab/item.php -p id -t users --load-session s.json

# 4. Extract a single query
python3 sqli2.py union  -u http://lab/item.php -p id -q "SELECT user()" -c 3
python3 sqli2.py blind  -u http://lab/item.php -p id --db mysql -q "SELECT user()"
python3 sqli2.py time   -u http://lab/item.php -p id --db mysql -q "SELECT user()"

# 5. Dump a table to CSV (resumable)
python3 sqli2.py dump -u http://lab/item.php -p id -t users \
  --channel blind --db mysql --limit 500 --offset 0 -o out/users.csv
```

If a dump gets interrupted, resume from the reported offset:

```bash
python3 sqli2.py dump -u http://lab/item.php -p id -t users -o out/users.csv --offset 137
```

## Notes

- `union`: if `-c` is not given, the column count is probed automatically via `ORDER BY`.
- `blind` / `time`: extracted character by character, slow — use `--delay` as needed to avoid rate limits.
- `dump` writes and flushes the CSV row by row, so it is safe to stop with `Ctrl+C`.
- The session stores cookies + tokens and is saved with `0600` permissions. Do not commit it.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow.

## License

[MIT](LICENSE)
