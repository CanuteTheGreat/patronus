# Patronus Quick Start

## On a router

1. Install with `patronus-install` (it shows the disks with `--list-disks`).
2. Open `https://ROUTER-IP` (port 443; port 80 only redirects) and finish the first-run wizard.
3. Check from the command line:

```bash
patronus status
patronus doctor          # setup check with PASS/FAIL and the fix
patronus metrics health  # link state, speed and errors per interface
```

## Back up and restore

```bash
patronus config export > backup.json
patronus config import backup.json   # replaces the configuration and applies it
```

All commands: `patronus --help`; each has an example under `patronus COMMAND --help`.
Details of the command line: [CLI-README.md](CLI-README.md).
