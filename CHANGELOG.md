# Changelog

Every change merged to `main` bumps the version in `printscan/__init__.py`
and gets a section here. On merge, GitHub Actions tags the commit `vX.Y.Z` and
publishes a release using that section as its notes. The running version is
shown in the portal footer and at `/healthz`.

Versioning: patch (0.1.**1**) for fixes and small changes, minor
(0.**2**.0) for each new plan step or feature, major (**1**.0.0) once it is
in production use.

## 0.6.0

- Step 4, inventory and reports. New **Reports** page for every role
  (admin, engineer and viewer), each report filterable by site and
  downloadable as CSV:
  - **Inventory summary:** printer counts by site, manufacturer, model and
    SNMP version, each split by status.
  - **Printers needing attention:** failed printers with the reason, printers
    not reached for a number of days (default 7), and printers still waiting
    for their first scan an hour after being added.
  - **Low supplies:** supplies at or below a percentage (default 20%),
    emptiest first.
  - **Page usage:** pages printed per printer and per site between two dates,
    worked out from the page counter history. A counter that goes down
    (reset or replaced) is not counted as negative pages.
- The dashboard shows how many printers need attention and how many supplies
  are low, linking to those reports.

## 0.5.0

- Step 3, per-job scan schedules. The portal now runs each part of the scan
  on its own interval (set under Schedules):
  - Reachability check (default every 15 minutes): ping, then IPP (631) and
    9100; printers where neither answers are marked failed with the reason.
    New and failed printers get the full scan, so a newly added IP is scanned
    on the next run.
  - Identify and SNMP inventory (daily): the full scan.
  - Supply levels (hourly) and page counters (daily): the IPP/9100 check and
    then IPP make, SNMP v3, SNMP v2c, IPP, reading only supplies or the page
    count, for printers that are online or partial. They never change a
    printer's status.
- Only one scan runs at a time; due parts queue behind a running scan.
- Schedules page: next run, last result, **Run now** per part, and a warning
  if the scheduler has stopped checking in. The dashboard shows the next run
  and the Scans page shows which part each run was.
- `printscan serve` runs the scheduler (`--no-scheduler` to turn it off).
  New `printscan scheduler` runs it on its own, `printscan scan --due` runs
  whatever is due once (for cron), and `printscan scan --job <part>` runs
  one part now. Several schedulers are safe together.
- A scan that stops saving results for 15 minutes (e.g. a restart mid-scan)
  is marked interrupted instead of blocking scans for 6 hours.
- New index on `scan_step_results.run_id`, added automatically on start.

## 0.4.0

- Step 2, the scan engine. Each printer is checked in this order:
  1. Ping. A failed ping is logged and the scan carries on.
  2. IPP (631) and raw print (9100). If neither answers, the printer is
     marked failed with the reason for each port.
  3. Read the make over IPP and match it to a manufacturer, try SNMP v3 with
     that manufacturer's settings, fall back to SNMP v2c (the manufacturer's
     community, else the global one), and if both fail keep what IPP gives
     (model, serial, firmware, page count, supply levels) and mark the
     printer partial.
- Every step is saved with its result and reason (for example "SNMP v3 auth
  password or protocol is wrong") and shown on the printer page.
- SNMP collects model, serial, MAC, firmware, SNMP name and location, page
  count and supply levels using standard MIBs. Page counts are kept as
  history for the reports step.
- New Scans page: run history for everyone and "Scan all printers now" for
  admins. Engineers and admins get "Scan now" on each printer.
- `printscan scan` runs a scan from the command line (all enabled printers,
  `--ip` for one, `--pending` for new ones), for cron or Task Scheduler until
  the built-in scheduler arrives in step 3.
- New settings: IPP details timeout (default 5 s) and how long scan step
  history is kept (default 30 days).
- New dependencies: `pysnmp` and `httpx`.

## 0.3.1

- Step 1 check: the test suite now also runs against real PostgreSQL, MySQL
  and SQL Server servers on every pull request, not only SQLite. Set
  `PRINTSCAN_TEST_DATABASE_URL` to run it locally against your own server.
- Fix a SQL Server error when changing or disabling an admin user (the
  "last admin" check used SQL that SQL Server rejects).
- Releases: create the missing v0.1.1 release on the PR 2 merge commit.

## 0.3.0

- Sites are shown as folders, each listing its printers in IP order. Printer
  icons carry a status dot: green online, yellow partial, red error, grey
  pending. Printers with no site sit in a "No site" folder, and a site name
  typed on a printer becomes a folder automatically.
- Site setup (admins): name, description and IPv4 subnets. Renaming a site
  moves its printers; deleting one moves them to "No site".
- Admin-only subnet discovery: checks every address in a site's subnets for
  IPP (631) or raw print (9100), not ping, and adds responders under the site
  as pending. Runs in the background with bounded concurrency; history shown
  on the site page. New settings: discovery timeout and connections at once.
- Shared TCP port probe for the upcoming scan engine.

## 0.2.0

- Printer list and CSV export are sorted in numeric IP order
  (10.0.0.2 before 10.0.0.10).
- After adding a printer you go back to the list, on the page with the new IP
  highlighted.

## 0.1.2

- Fix the test and release workflows: GitHub's checkout action can't fetch
  this repository's SHA-256 history, so they check out with plain git.

## 0.1.1

- Show the version in the portal footer.
- Tag and release every merge to `main` automatically; run tests on pull requests.

## 0.1.0

- Portal foundations: setup wizard with SQL Server, PostgreSQL, MySQL or SQLite;
  logins with admin, engineer and viewer roles; add printers by IP or CSV
  import; per-manufacturer SNMP v3 and global v2c settings (encrypted); per-part
  scan schedules; schema ready for the scan engine.
