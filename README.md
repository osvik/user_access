# user_access

Report successful SSH authentications and session openings for all accounts,
including root and service accounts. Run from Bash or another shell on Debian
12–13 or Ubuntu 20.04–26.04 with Python 3.8+ at `/usr/bin/python3`. No pip
packages are needed.

```sh
sudo ./user_access                 # last 14 days
sudo ./user_access 7               # last 7 × 24 hours
sudo ./user_access 30 --source files
sudo ./user_access 1 --verbose
sudo ./user_access 7 --no-cron --verbose
sudo ./user_access --interactive
sudo ./user_access 14 --verbose --no-cron --collapse
sudo ./user_access 14 --exclude mysql:su-l:uid=0
sudo ./user_access 14 --exclude-user mysql
```

You can combine short options after one dash. For example,
`sudo ./user_access 7 -vnc` is equivalent to
`sudo ./user_access 7 --verbose --no-cron --collapse`.

To install a system-wide copy, run
`sudo install -m 0755 -o root -g root user_access /usr/local/bin/user_access`.
Then use `sudo user_access 7`.

Output is tab-separated, oldest first, with ISO 8601 timestamps in UTC.
For example,

```text
DATE_TIME	USER	CHANNEL
2026-02-03T09:12:14+00:00	ana	sftp
2026-02-03T09:16:22+00:00	root	sudo
2026-02-03T09:20:01+00:00	backup	cron
```

## Unverified entries

Any local user can write messages that look like logins. In journal mode, the
tool compares each message with the sender's UID and program recorded by the
journal. It adds `-unverified` to the channel, as in `ssh-unverified`, when they
do not support the claim.

- Messages from root processes are trusted. Other senders are trusted only for
  known programs such as `su`, `sudo` and `sshd`, and only about their own
  account. Users can still forge entries about their own activity.
- An unverified entry is not always forged. For example, the journal may not
  have recorded the program, or someone may have used `su` to change account
  before running `sudo`.
- Unverified entries never replace real ones, supply commands or get collapsed.
  To exclude them with `--exclude`, use the full channel name.
- `auth.log` does not record senders, so file mode cannot mark forged entries.
  The tool prints a note when it reads those files.

## Optional filters and details

- `-n`, `--no-cron` hides `cron` and `crond` sessions. Other automation, such
  as a scheduled `su-l` invocation, can still appear.
- `-i`, `--interactive` selects SSH shells and terminals, console logins, common desktop
  logins (including autologin), and sudo sessions with a logged terminal.
  These are clues to interactive use. Automation can also use a terminal.
  Generic `ssh` rows, SSH commands, SFTP and `su` sessions are excluded.
  A real SSH login may therefore be missing if the server only logged
  authentication and has no login records. Use `--no-cron` for a broader review.
- `-v`, `--verbose` adds `INITIATOR`, `SOURCE` and `COMMAND` to the same rows.
  A dash means unavailable or ambiguous. **Commands may contain secrets.**
  Review the output before sharing it.
- `--exclude-user mysql` removes all accesses to the target account, including SSH.
- `--exclude mysql:su-l:uid=0` removes only rows matching that exact target,
  channel and initiator. Use the values shown by `--verbose`, including
  `-` for an unknown initiator. A named `root` and `uid=0` are distinct.
  Both exclusion flags can be repeated and work without `--verbose`.
- `-c`, `--collapse` applies after filtering. It moves regular runs of `su`, `su-l`,
  `runuser`, `runuser-l`, `cron` and `crond` into a separate **RECURRING ACTIVITY**
  table at the end. SSH, SFTP, sudo and other channels stay in the main table.

A run needs five consecutive events with the same user, channel, initiator,
source and command at regular intervals. The report estimates the interval
in whole seconds and allows up to 10% timing variation, capped at two seconds
from each expected time. Extra off-schedule events stay visible. A missed
occurrence ends the run. Regular timing alone cannot establish who started
a task. Omit `--collapse` to review every timestamp or consume a single TSV table.

The summary shows the initiator, count, interval and first and last timestamps.
Only `--verbose` displays sources and commands, even when used for grouping.

The initiator comes from su, runuser or sudo logs and may be a numeric
UID. SSH and SFTP provide the remote address when logged. Sudo command
records are matched by PID within the preceding 10 seconds. A crafted
directory name or variable can add misleading text before the real command.
If sudoers sets `log_format=json`, sudo sessions lack their command and are
missing from `--interactive`.
SSH commands are usually unavailable. The tool does not infer that a
nearby SSH login initiated a sudo command.

For cron, both `--verbose` and `--collapse` request journal `CMD` entries. Because cron
can log the command under a different PID, the report pairs a session
with a command only when each has a single match for the same account
within two seconds. This is an estimate. The scheduled command may itself
check conditions and exit. File mode reads only authentication logs,
which often lack cron commands.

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
- An SSH session start within a minute of authentication adds its type to the
  connection row, which keeps the authentication time. Later or additional
  sessions on the same connection appear separately. Independent SFTP server
  messages can produce extra rows because they lack a shared connection ID.
  Treat rows as log evidence, not a count of unique visits.
- The default reads the system journal. If the journal starts later than the
  requested period, `/var/log/auth.log` and its numbered rotations, including
  gzip files, supply the earlier dates. They also replace a journal that is
  unavailable or has no matching records. Use `--source journal` or
  `--source files` to read only one of them.
- By default, the tool also reads the login records behind the `last` command:
  `/var/log/wtmp` and its rotations, or `/var/log/wtmp.db` on Debian 13 and
  other systems that use wtmpdb. `--source journal` and `--source files` skip them.
  - `ssh-tty` means an SSH login opened a terminal. Records are matched by
    user, address and time, so simultaneous logins from one address can be
    confused. A command run with `ssh -t` also opens a terminal.
  - `login-record` means the login appears only in these records. It can be an
    extra terminal on a shared connection, a login from before the
    first available log, or one missing from the logs.
  - They do not include SFTP or SSH commands without a terminal.
- A warning shows any part of the period before the first available log.
  A system that was switched off then looks the same as one with missing logs.
  Gaps after the first available log are not detected.
- Missing, rotated-away or disabled logs cannot be recovered. Jobs without
  a recorded session opening, such as some systemd services, may be absent.
  Traditional syslog dates use local time and an inferred year based on file
  modification time. Copied files and daylight-saving changes can be ambiguous.
  Log messages are not tamper-proof.

Run the fixture tests with `python3 -B test_user_access.py`.
