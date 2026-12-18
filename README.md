# sqli2.py

Toolkit SQL injection lanjutan untuk **lab / target yang lo punya izin**: login form dengan CSRF token, deteksi parameter rentan, enumerasi tabel/kolom, sampai dump tabel ke CSV (streaming & resumable).

> ⚠️ **Legal.** Cuma pakai di environment lab, CTF, atau sistem yang lo punya izin tertulis. Penyalahgunaan adalah tanggung jawab lo sendiri.

## Requirement

- Python 3.8+
- [`requests`](https://pypi.org/project/requests/)

## Instalasi

```bash
git clone <repo-url> sqli-lab
cd sqli-lab
python3 -m venv venv
source venv/bin/activate
pip install requests
```

Atau langsung pakai venv yang udah ada:

```bash
./venv/bin/python sqli2.py --help
```

## Pemakaian singkat

```bash
python3 sqli2.py <mode> -u URL [options]
```

Lihat semua opsi dan daftar mode:

```bash
python3 sqli2.py --help
```

### Mode

| Mode      | Fungsi                                              | Wajib                          |
|-----------|-----------------------------------------------------|--------------------------------|
| `auth`    | Login + handle CSRF, simpan session                 | `-u`, `--user`, `--pass`       |
| `detect`  | Cek parameter rentan (error/boolean/time based)     | `-u`, `-p`                     |
| `columns` | Hitung jumlah kolom buat UNION                      | `-u`, `-p`                     |
| `union`   | Tarik satu query lewat UNION                        | `-u`, `-p`                     |
| `blind`   | Tarik satu query lewat boolean blind                | `-u`, `-p`, `--db`             |
| `time`    | Tarik satu query lewat time blind                   | `-u`, `-p`, `--db`             |
| `fuzz`    | Fuzz payload login bypass                           | `-u`, `-f`                     |
| `tables`  | Enumerasi nama tabel                                | `-u`, `-p`                     |
| `cols`    | Enumerasi nama kolom sebuah tabel                   | `-u`, `-p`, `-t`               |
| `dump`    | Dump tabel ke CSV (streaming, resumable)            | `-u`, `-p`, `-t`               |

### Opsi penting

| Opsi | Keterangan |
|------|------------|
| `-u, --url URL` | URL target |
| `-p, --param PARAM` | Parameter yang di-inject |
| `-m, --method GET\|POST` | Metode HTTP (default `GET`) |
| `-d, --data K=V` | Data tambahan (bisa diulang) |
| `-f, --field FIELD` | Field form login untuk `fuzz` (bisa diulang) |
| `--user`, `--pass` | Kredensial login (`auth`) |
| `--user-field`, `--pass-field` | Nama field form login (default `username` / `password`) |
| `--success-sig STR` | String penanda login sukses |
| `--save-session FILE` / `--load-session FILE` | Simpan / muat session (cookie + token) |
| `--cookie`, `--header 'K: V'` | Header/cookie manual |
| `--token-url`, `--token-refresh` | Refresh CSRF token tiap request |
| `--db mysql\|postgres\|mssql\|sqlite` | DBMS target (default `mysql`) |
| `--channel union\|blind\|time` | Kanal ekstraksi (default `blind`) |
| `--comment STR` | Komentar SQL penutup (default `-- -`) |
| `-c, --cols N` | Jumlah kolom (lewati probing) |
| `-t, --table TABLE` | Nama tabel |
| `-C, --column COL` | Kolom untuk dump (bisa diulang) |
| `-q, --query SQL` | Query skalar (default `SELECT version()`) |
| `--limit`, `--offset` | Batas & offset baris dump |
| `-o, --out FILE` | Path CSV output |
| `--delay`, `--timeout` | Jeda antar request & timeout |
| `--proxy`, `--no-verify` | Proxy & matikan verifikasi TLS |
| `--no-banner` | Sembunyikan banner |

## Contoh

```bash
# 1. Login, simpan session
python3 sqli2.py auth -u http://lab/login.php \
  --user admin --pass admin \
  --success-sig Dashboard --save-session s.json

# 2. Deteksi parameter rentan
python3 sqli2.py detect -u http://lab/item.php -p id

# 3. Enumerasi tabel & kolom (pakai session)
python3 sqli2.py tables -u http://lab/item.php -p id --load-session s.json
python3 sqli2.py cols   -u http://lab/item.php -p id -t users --load-session s.json

# 4. Tarik satu query
python3 sqli2.py union  -u http://lab/item.php -p id -q "SELECT user()" -c 3
python3 sqli2.py blind  -u http://lab/item.php -p id --db mysql -q "SELECT user()"
python3 sqli2.py time   -u http://lab/item.php -p id --db mysql -q "SELECT user()"

# 5. Dump tabel ke CSV (resumable)
python3 sqli2.py dump -u http://lab/item.php -p id -t users \
  --channel blind --db mysql --limit 500 --offset 0 -o out/users.csv
```

Kalau dump terputus, lanjutkan dari offset yang dilaporkan:

```bash
python3 sqli2.py dump -u http://lab/item.php -p id -t users -o out/users.csv --offset 137
```

## Catatan

- `union`: kalau `-c` nggak dikasih, jumlah kolom di-probing otomatis lewat `ORDER BY`.
- `blind` / `time`: ekstraksi per karakter, lambat — pakai `--delay` secukupnya biar nggak kena rate limit.
- `dump` nulis CSV per baris dan nge-`flush`, jadi aman kalau dihentikan (`Ctrl+C`).
- Session berisi cookie + token, disimpan dengan permission `0600`. Jangan di-commit.
