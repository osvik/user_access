# user_acess

Report successful SSH authentications and session openings for all accounts,
including root and service accounts. Run from Bash or another shell on Debian
12–13 or Ubuntu 20.04–26.04 with Python 3.8+ at `/usr/bin/python3`. No pip
packages are needed.

```sh
sudo ./user_acess                 # last 14 days
sudo ./user_acess 7               # last 7 × 24 hours
sudo ./user_acess 30 --source files
```

To install a system-wide copy, run
`sudo install -m 0755 -o root -g root user_acess /usr/local/bin/user_acess`.
Then use `sudo user_acess 7`.

Output is tab-separated, oldest first, with ISO 8601 timestamps in UTC.
For example,

```text
DATE_TIME	USER	CHANNEL
2026-02-03T09:12:14+00:00	ana	sftp
2026-02-03T09:16:22+00:00	root	sudo
2026-02-03T09:20:01+00:00	backup	cron
```

## Reading the report

- For `su` and `sudo`, USER is the account entered. The channel is the
  PAM service, which can also be `su-l`, `sudo-i`, `login`, `gdm-password`,
  `lightdm`, `sddm`, `cron`, or another service. The tool reads
  `pam_unix` session openings and skips the per-user `systemd-user` manager.
  Running the report with sudo may itself create a root entry.
- `ssh` means authentication succeeded or an SSH PAM session opened.
  Authentication alone does not prove a shell or command ran. When available,
  OpenSSH session details identify `ssh-shell`, `ssh-command`, `sftp` or
  `ssh-subsystem`. Remote commands need no terminal. For more detail on
  future sessions, an administrator can enable `LogLevel VERBOSE` in sshd.
  Review logging volume and privacy first. This tool changes no server settings.
- A matching SSH session start replaces the initial connection row. Additional
  sessions on a shared connection appear separately. Independent SFTP server
  messages can produce extra rows because they lack a shared connection ID.
  Treat rows as log evidence, not a count of unique visits.
- The default reads the system journal first. If unavailable or no matching
  records are found, it tries `/var/log/auth.log` and numbered rotations,
  including gzip files. Sources are never merged. If the journal only covers
  the latest boot, use `--source files` to check older records. Use
  `--source journal` to query only the journal.
- Missing, rotated-away or disabled logs cannot be recovered. Jobs without
  a recorded session opening, such as some systemd services, may be absent.
  Traditional syslog dates use local time and an inferred year based on file
  modification time. Copied files and daylight-saving changes can be ambiguous.
  Log messages are not tamper-proof.

Run the fixture tests with `python3 -B test_user_acess.py`.
