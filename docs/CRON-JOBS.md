# Cron jobs

Scheduled commands, like pfSense's Cron package and OPNsense's Settings: Cron.
Page `/svc/cron` (System menu: Cron jobs), API `/api/svc/cron/jobs`, CLI `patronus cron`.

* A job has a name, the five cron fields (minute, hour, day of month, month, day of week),
  an account, a one-line command, an enabled switch and a description.
* Schedule fields accept numbers, `*`, lists, ranges and steps (`*/5`, `10-40/5`, `1,15`), and
  month/day names (`jan`, `mon-fri`), which are stored as numbers. Anything else is refused with the
  field named (`minute (61 is out of range (minute 0-59))`).
* The command is one line (no newline, NUL or other control character: a newline would start a second
  crontab entry). `%` is escaped so it reaches the command literally.
* Account: `nobody` (default) or `root`. Nothing else, so a typo cannot create an entry for an
  account that does not exist, and the safe choice is the default. Changing jobs needs an admin
  session, the same trust as a root shell.
* The store (`cron_jobs`) is part of config generations, backups and GitOps. The applier writes the
  enabled jobs to ONE file, `/etc/cron.d/patronus-jobs` (marker line, mode 0644, atomic rename) and
  removes it when no job is enabled. A hand-written file of that name is never overwritten or removed.
  cronie (both OpenRC and systemd images) notices the directory change by itself; the applier only makes
  sure `cronie` is enabled and running.
* Output is discarded (`MAILTO=""`; the images have no MTA): redirect to a file or use `logger`.
* Not covered: `@reboot`/`@daily` shortcuts, per-job environment, run-now button.

Proof: `tools/vmtest/scenarios/installed_cron.py` on the installed openrc and systemd images
(claim C1777).
