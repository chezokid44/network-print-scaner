# Printer Inventory (network printer scanner)

A web portal where engineers add printer IP addresses and everyone can see and
report on the printer estate. The scanner checks each printer in this order:

1. **Ping.** A failed ping is logged but does not stop the scan, since many
   printers ignore ping.
2. **IPP (631) / raw print (9100).** If neither answers, the printer is marked
   *failed* with the reason.
3. **Identify and query.** Read the manufacturer over IPP, try **SNMP v3** with
   that manufacturer's settings, fall back to **SNMP v2c**, and if both fail
   collect what IPP can provide.

Each step's result and reason is saved and shown on the printer page. Status:
**online** (SNMP worked), **partial** (reachable, IPP details only),
**failed** (neither 631 nor 9100 answered), **pending** (not scanned yet).

Each part of the scan has its own schedule (e.g. reachability every 15 minutes,
SNMP inventory once a day). Sized for up to about 1,000 printers.

## What's built so far

- Python, FastAPI and SQLAlchemy.
- **Database choice at install:** SQL Server, PostgreSQL, MySQL/MariaDB or SQLite.
- **Setup wizard** at `/setup` (or `printscan init` on the command line) that
  tests the connection, creates the tables, seeds manufacturers and scan
  schedules, and creates the first admin.
- **Logins with roles:** admin (everything), engineer (add/edit printers),
  viewer (view and export).
- **Printers:** add one IP at a time or import a CSV, search and filter, CSV export.
- **Admin:** per-manufacturer SNMP v3 settings, global SNMP v2c community with
  optional per-manufacturer override, timeouts, scan schedules, users.
  SNMP passwords and communities are encrypted at rest and never shown again.

- **Sites as folders:** each site is a folder of its printers (in IP order).
  Every printer icon has a status dot: green online, yellow partial, red
  error, grey pending. A site's setup holds its IPv4 subnets (each /20 or
  smaller).
- **Subnet discovery (admins only):** sweeps every address in a site's
  subnets for IPP (631) or raw print (9100), not ping, and adds whatever
  answers under that site as pending. It runs in the background, up to 256
  connections at once with a 1 second timeout (both adjustable under SNMP
  settings), so a /24 takes a few seconds. The port probe it uses
  (`printscan/scanner/probe.py`) is shared with the scan engine.

- **Scan engine** (`printscan/scanner/`): ping, IPP/9100 port check, IPP
  Get-Printer-Attributes, SNMP v3 then v2c (pysnmp). Collects make and model,
  serial, MAC, firmware, SNMP name and location, page count (kept as history)
  and supply levels. Printers are scanned in parallel (the "printers scanned
  at once" setting, default 50). Step history is kept for 30 days by default.
- **Running scans:** the **Scans** page shows run history; admins can scan
  every enabled printer now, and engineers can **Scan now** a single printer.
  From the server, `printscan scan` scans all enabled printers
  (`--ip 10.0.0.5` for one, `--pending` for printers not scanned yet).

- **Scan schedules** (step 3, `printscan/scanner/scheduler.py`): each part
  of the scan runs on its own interval, set by admins under **Schedules**:

  | Part | Default | What it does |
  |---|---|---|
  | Reachability check | 15 min | Ping, then IPP (631) / 9100. Marks printers failed if neither port answers. New (pending) and failed printers get the whole scan, so an IP an engineer adds is scanned within 15 minutes. |
  | Identify and SNMP inventory | daily | The whole scan: IPP make, SNMP v3, SNMP v2c, IPP fallback. |
  | Supply levels | hourly | IPP/9100 check, then the step 3 order reading only supply levels. Online and partial printers only. |
  | Page counters | daily | The same, reading only the page count (kept as history for reports). |

  Only one scan runs at a time; a part that comes due while another is
  running starts when it finishes. The Schedules page shows each part's last
  and next run and last result, has **Run now** for each part, and warns if
  the scheduler has stopped checking in.
- **Where the scheduler runs:** `printscan serve` runs it inside the portal
  (checks every 30 seconds). Alternatives: `printscan serve --no-scheduler`
  plus `printscan scheduler` as its own service, or `printscan scan --due`
  every few minutes from cron / Windows Task Scheduler. Running more than one
  is safe: each due part is claimed by one process only.
  `printscan scan --job supplies` (or `reachability`, `inventory`,
  `counters`) runs one part now.
- A run that stops saving results for 15 minutes (for example because the
  server restarted mid-scan) is marked interrupted so it no longer blocks
  the schedule.

- **Reports** (step 4, `printscan/reports.py`), open to every role, each
  filterable by site and downloadable as CSV:

  | Report | What it shows |
  |---|---|
  | Inventory summary | Printer counts by site, manufacturer, model and SNMP version, split by status. |
  | Printers needing attention | Failed printers with the reason, printers not reached for N days (default 7), printers still not scanned an hour after being added. Printers left out of scans are not listed. |
  | Low supplies | Supplies at or below a percentage (default 20%), emptiest first. |
  | Page usage | Pages printed per printer and per site between two dates, from the page counter history. Counter resets are skipped. |

  The dashboard links to the attention and low supplies reports with their
  counts. The full printer list with every scanned field is still under
  **All printers > Export CSV**.

Reports (step 4) are still to come.

### Scanner notes

- Ping uses the system `ping` command, so no admin rights are needed.
- IPP is read over HTTP on port 631, then HTTPS if the printer insists on TLS.
  Printer certificates are self-signed, so they are not verified; the request
  only reads status information. Proxy settings in the environment are
  ignored for printer traffic.
- SNMP uses UDP 161. v3 supports MD5/SHA/SHA-2 auth and DES/3DES/AES privacy.
  A wrong v3 privacy password usually shows as "no SNMP v3 reply", because
  printers silently drop packets they can't decrypt.

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install .                 # SQLite only
pip install '.[postgres]'     # or [mysql], [mssql], [all-db]
printscan serve               # http://<server>:8000
```

On first start the console prints a **setup code**. Open `/setup` in a browser,
enter the code, pick the database and create the admin account.

SQL Server needs the Microsoft ODBC driver on the server
(default name `ODBC Driver 18 for SQL Server`, editable in the wizard). For
PostgreSQL, MySQL and SQL Server the database itself must already exist; the
wizard creates the tables inside it.

### Headless install

```bash
printscan init --db-type postgres --host db01 --database printscan --username printscan \
  --admin-username admin            # prompts for passwords
printscan create-user jsmith --role engineer
```

## Configuration

Install writes `instance/config.json` (override with `PRINTSCAN_CONFIG`). It
holds the database URL, the session signing key and the **encryption key for
SNMP secrets**. Back it up and keep it private: without it, saved SNMP
credentials have to be re-entered. `PRINTSCAN_DATABASE_URL` overrides the
stored URL.

Run behind HTTPS (e.g. IIS, nginx or a load balancer) in production.

## CSV import format

```csv
ip_address,hostname,location,site,asset_tag,notes
10.0.0.25,PRN-FINANCE-01,Floor 2 Finance,HQ,A12345,
```

Only `ip_address` is required (`ip` also works). A file with one IP per line
and no header is accepted too. IPs already in the inventory are skipped and
reported.

## Development

```bash
pip install -e '.[dev]'
pytest
```

The suite uses SQLite by default. To run it against a real server, point
`PRINTSCAN_TEST_DATABASE_URL` at an empty test database (its tables are dropped
and recreated for each test), for example
`postgresql+psycopg://user:pass@db01/printscan_test`. CI runs it against
PostgreSQL, MySQL and SQL Server on every pull request.
