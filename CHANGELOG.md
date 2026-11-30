# Changelog

Every change merged to `main` bumps the version in `printscan/__init__.py`
and gets a section here. On merge, GitHub Actions tags the commit `vX.Y.Z` and
publishes a release using that section as its notes. The running version is
shown in the portal footer and at `/healthz`.

Versioning: patch (0.1.**1**) for fixes and small changes, minor
(0.**2**.0) for each new plan step or feature, major (**1**.0.0) once it is
in production use.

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
