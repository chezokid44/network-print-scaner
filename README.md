# Printer Inventory (network printer scanner)

A web portal where engineers add printer IP addresses and everyone can see and
report on the printer estate. A scheduled scanner (next step) checks each
printer in this order:

1. **Ping.** A failed ping is logged but does not stop the scan, since many
   printers ignore ping.
2. **IPP (631) / raw print (9100).** If neither answers, the printer is marked
   *failed* with the reason.
3. **Identify and query.** Read the manufacturer over IPP, try **SNMP v3** with
   that manufacturer's settings, fall back to **SNMP v2c**, and if both fail
   collect what IPP can provide.

Each part of the scan has its own schedule (e.g. reachability every 15 minutes,
SNMP inventory once a day). Sized for up to about 1,000 printers.

## What's in this first step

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

The scan engine and reports come in later steps; the tables for scan runs,
per-step results, supplies and page counters are already in place.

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
