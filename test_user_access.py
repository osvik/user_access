from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import gzip
import io
import json
import os
from pathlib import Path
import runpy
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch, MagicMock

app = runpy.run_path(str(Path(__file__).with_name("user_access")))
read_logins = app["login_records"]
app["main"].__globals__["login_records"] = lambda since, now: []  # Not this machine's.
now = datetime(2025, 1, 2, 12, tzinfo=timezone.utc)
since = now - timedelta(days=14)


class ReportTests(unittest.TestCase):
    def report(self, messages):
        records = [(since + timedelta(seconds=i), tag, pid, msg, True)
                   for i, (tag, pid, msg) in enumerate(messages)]
        return [(user, channel) for _, user, channel in app["events"](
            app["candidates"](reversed(records)))]

    def cli(self, messages, *args):
        logs = [(since + timedelta(seconds=i), tag, pid, msg, not untrusted)
                for i, (tag, pid, msg, *untrusted) in enumerate(messages)]
        out = io.StringIO()
        with patch.dict(app["main"].__globals__, journal=MagicMock(return_value=logs),
                        journal_start=lambda since: since), \
                patch("sys.argv", ["user_access", "--source", "journal", *args]), redirect_stdout(out):
            app["main"]()
        return [line.split("\t")[1:] for line in out.getvalue().splitlines()]

    def test_exclusions(self):
        msg = "pam_unix(su-l:session): session opened for user mysql by "
        messages = [("su", "1", msg + "(uid=0)"), ("su", "2", msg + "ann(uid=1000)"),
                    ("sshd", "3", "Accepted password for mysql from ::1 port 42"),
                    ("su", "4", msg.replace("mysql", "bob") + "(uid=0)")]
        self.assertEqual(self.cli(messages, "--exclude", "mysql:su-l:uid=0",
                                  "--exclude", "bob:su-l:uid=0")[1:],
                         [["mysql", "su-l"], ["mysql", "ssh"]])
        self.assertEqual(self.cli(messages, "--exclude-user", "mysql")[1:], [["bob", "su-l"]])
        self.assertEqual(self.cli(messages, "--exclude-user", "mysql", "--exclude-user", "bob")[1:], [])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.cli(messages, "--exclude", "mysql:su-l")

    def test_short_options(self):
        messages = [("su", "1", "pam_unix(su-l:session): session opened for user mysql by (uid=0)")] * 5
        messages.append(("CRON", "2", "pam_unix(cron:session): session opened for user root by (uid=0)"))
        expected = self.cli(messages, "7", "--verbose", "--no-cron", "--collapse")
        self.assertEqual(self.cli(messages, "7", "-vnc"), expected)
        self.assertEqual(self.cli(messages, "-v", "-n", "-c", "7"), expected)
        self.assertEqual(self.cli(messages, "-iv"), self.cli(messages, "--interactive", "--verbose"))

    def test_collapse_cli(self):
        message = ("su", "1", "pam_unix(su-l:session): session opened for user mysql by (uid=0)")
        self.assertEqual(len(self.cli([message] * 5)), 6)
        self.assertEqual(len(self.cli([message] * 4, "--collapse")), 5)
        result = self.cli([message] * 5, "--collapse", "--verbose", "--no-cron")
        self.assertEqual(result[-1], ["su-l", "uid=0", "-", "-", "5", "1s",
                                      since.isoformat(), (since + timedelta(seconds=4)).isoformat()])
        self.assertEqual(len(self.cli([message] * 5, "--collapse", "--exclude", "mysql:su-l:uid=0")), 1)

    def test_collapse_jitter_and_extras(self):
        key = ("mysql", "su-l", "uid=0", "", "")
        times = [0, 900, 1801, 2700, 3600, 3900, 4500, 5400, 7200]
        rows = [(since + timedelta(seconds=t), *key) for t in times]
        visible, summary = app["collapse"](rows)
        self.assertEqual(list(visible), [rows[5], rows[-1]])
        self.assertEqual(summary, [(since, rows[-2][0], key, 7, 900)])
        self.assertEqual(app["interval"](900), "15m")

    def test_collapse_preserves_distinct_activity(self):
        keys = [("ann", channel, "", "", "") for channel in
                ("ssh", "ssh-shell", "ssh-command", "sftp", "sudo", "sudo-i", "login")]
        rows = [(since + timedelta(minutes=i), *key) for i in range(6) for key in keys]
        for i in range(6):
            stamp = since + timedelta(minutes=i)
            rows.append((stamp, "mysql", "su", str(i % 2), "", ""))
            rows.append((stamp, "root", "cron", "", "", str(i % 2)))
        visible, summary = app["collapse"](sorted(rows))
        self.assertEqual(list(visible), sorted(rows))
        self.assertEqual(summary, [])

    def test_cron(self):
        messages = [
            ("CRON", "2", "pam_unix(cron:session): session opened for user root by (uid=0)"),
            ("CRON", "3", "(root) CMD (cd / && run-parts --report /etc/cron.hourly)"),
            ("su", "4", "pam_unix(su-l:session): session opened for user mysql(uid=100) by root(uid=0)")]
        self.assertEqual(self.cli(messages, "--verbose", "7"), [
            ["USER", "CHANNEL", "INITIATOR", "SOURCE", "COMMAND"],
            ["root", "cron", "-", "-", "cd / && run-parts --report /etc/cron.hourly"],
            ["mysql", "su-l", "root", "-", "-"]])
        self.assertEqual(self.cli(messages, "--no-cron")[1:], [["mysql", "su-l"]])
        self.assertEqual(self.cli(messages, "--no-cron", "--verbose")[1:],
                         [["mysql", "su-l", "root", "-", "-"]])
        self.assertEqual(self.cli(messages[:2] + [("CRON", "5", "(root) CMD (other)")],
                                  "--verbose")[1][-1], "-")

    def test_interactive(self):
        messages = [
            ("sshd", "1", "Accepted publickey for ann from ::1 port 42 ssh2"),
            ("sshd", "2", "Starting session: shell on pts/0 for ann from ::1 port 42 id 0"),
            ("sshd", "3", "Accepted password for bob from ::2 port 43 ssh2"),
            ("sshd", "4", "Starting session: command for bob from ::3 port 44 id 0"),
            ("internal-sftp", "5", "session opened for local user ann from [::4]"),
            ("login", "6", "pam_unix(login:session): session opened for user joe"),
            ("gdm", "7", "pam_unix(gdm-password:session): session opened for user mia"),
            ("su", "8", "pam_unix(su-l:session): session opened for user mysql by (uid=0)"),
            ("CRON", "9", "pam_unix(cron:session): session opened for user root")]
        self.assertEqual(self.cli(messages, "--interactive", "--verbose")[1:], [
            ["ann", "ssh-shell", "-", "::1", "-"], ["joe", "login", "-", "-", "-"],
            ["mia", "gdm-password", "-", "-", "-"]])
        self.assertEqual(self.cli(messages, "--verbose")[4], ["ann", "sftp", "-", "::4", "-"])

    def test_sudo(self):
        messages = [
            ("sudo", "8", " ann : TTY=pts/0 ; PWD=/home/ann ; USER=root ; COMMAND=/bin/echo a\tb"),
            ("sudo", "9", "pam_unix(sudo:session): session opened for user root by (uid=12)"),
            ("sudo", "8", "pam_unix(sudo:session): session opened for user root(uid=0) by ann(uid=12)"),
            ("sudo", "3", " bob : PWD=/ ; USER=root ; COMMAND=/bin/true"),
            ("sudo", "3", "pam_unix(sudo:session): session opened for user root by bob(uid=10)")]
        self.assertEqual(self.cli(messages, "--verbose")[1:], [
            ["root", "sudo", "uid=12", "-", "-"],
            ["root", "sudo", "ann", "-", r"/bin/echo a\tb"],
            ["root", "sudo", "bob", "-", "/bin/true"]])
        self.assertEqual(self.cli(messages, "--interactive")[1:], [["root", "sudo"]])

    def test_sudo_cannot_hide(self):
        pam = "pam_unix(sudo:session): session opened for user root(uid=0) by ann(uid=0)"
        cases = [  # Record after the terminal, command shown
            ("PWD=/ ; USER=root ; COMMAND=/bin/bash", "/bin/bash"),
            ("PWD=/a ; USER=zz ; COMMAND=ls ; USER=root ; COMMAND=/bin/bash", "/bin/bash"),
            ("PWD=/a ; USER=root ; COMMAND=ls ; USER=root ; COMMAND=/bin/bash",
             "ls ; USER=root ; COMMAND=/bin/bash"),
            ("PWD=/a ; USER=root ; x ; USER=root ; COMMAND=/bin/bash", "/bin/bash"),
            ("PWD=/a\n ; USER=root ; COMMAND=/bin/bash", "/bin/bash"),
            ("PWD=/ ; USER=root ; ENV=A=b ; COMMAND=/bin/bash", "/bin/bash"),
            ("CHROOT=/c ; PWD=/ ; USER=root ; GROUP=adm ; TSID=000001 ; COMMAND=/bin/bash", "/bin/bash"),
            ("USER=root ; COMMAND=/bin/bash", "/bin/bash"),
            ("PWD=/very/long/path/moved/the/rest/to/another/message", "-")]
        for user in ("ann", "root"):  # sudo and PAM may disagree about the caller.
            for record, command in cases:
                messages = [("sudo", "1", "%s : TTY=pts/0 ; %s" % (user, record)), ("sudo", "1", pam)]
                self.assertEqual(self.cli(messages, "-iv")[1:], [["root", "sudo", "ann", "-", command]])
        for record in ("PWD=/a ; TTY=pts/0 ; USER=root ; COMMAND=x", "TTY=unknown ; PWD=/ ; USER=root ; COMMAND=x",
                       "3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=x"):
            self.assertEqual(self.cli([("sudo", "1", "ann : " + record), ("sudo", "1", pam)], "-i")[1:], [])

    def test_sudo_formats(self):
        pam = ("sudo", "1", "pam_unix(sudo:session): session opened for user root(uid=0) by ann(uid=0)")
        def command(*messages):
            rows = self.cli([("sudo", "1", *m) if isinstance(m, tuple) else ("sudo", "1", m)
                             for m in messages] + [pam], "-iv")[1:]
            self.assertEqual([row[:3] for row in rows], [["root", "sudo", "ann"]])
            return rows[0][-1]
        first = "     ann : HOST=web ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo one"
        more = "     ann : (command continued) %s"
        self.assertEqual(command(first), "/bin/echo one")
        self.assertEqual(command(first, more % "two", more % "three"), "/bin/echo one two three")
        self.assertEqual(command(first, (more % "fake", "forged")), "/bin/echo one")
        self.assertEqual(command("ann : TTY=pts/0 ; PWD=/long", more % "; USER=root ; COMMAND=/bin/true"),
                         "/bin/true")
        # A continuation without a beginning is ignored.
        self.assertEqual(command(more % "stray", first), "/bin/echo one")
        # sudo-rs
        self.assertEqual(command("ann : TTY=/dev/pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo one [...]",
                                 "[...]  two [...]", "[...]  three"), "/bin/echo one two three")
        with patch("pwd.getpwuid", return_value=MagicMock(pw_name="ann")):
            for message, expected in ((more % "x", True), ("[...] x", True), ("bob : (command continued) x", False)):
                self.assertIs(app["verified"]("1001", "/usr/bin/sudo", message), expected)

    def test_journal_binary_message(self):
        entry = dict(__REALTIME_TIMESTAMP=str(int(since.timestamp() * 1e6)), _PID="1", _UID="0",
                     SYSLOG_IDENTIFIER="sudo",
                     MESSAGE=list(b"ann : TTY=pts/0 ; PWD=/\xff ; USER=root ; COMMAND=/bin/bash"))
        proc = MagicMock(stdout=[json.dumps(entry), json.dumps(dict(entry, MESSAGE=["a", "b"]))])
        proc.__enter__.return_value = proc
        proc.wait.return_value = 0
        with patch("subprocess.Popen", return_value=proc):
            records = list(app["journal"](since, now))
        self.assertEqual([r[3] for r in records],
                         ["ann : TTY=pts/0 ; PWD=/\ufffd ; USER=root ; COMMAND=/bin/bash"])

    def test_ssh(self):
        for tag in ("sshd", "sshd-session"):
            connection = [
                (tag, "1", "Accepted publickey for ann from ::1 port 42 ssh2"),
                (tag, "1", "pam_unix(sshd:session): session opened for user ann(uid=1001) by (uid=0)")]
            self.assertEqual(self.report(connection), [("ann", "ssh")])
            self.assertEqual(self.report(connection + [
                (tag, "2", "Starting session: %s for ann from ::1 port 42 id 0" % kind)
                for kind in ("subsystem 'sftp'", "command", "shell on pts/0",
                             "forced-command (config) 'internal-sftp'")]),
                [("ann", label) for label in ("sftp", "ssh-command", "ssh-shell", "sftp")])

    def test_ssh_keeps_authentication_time(self):
        def at(seconds, tag, message):
            return since + timedelta(seconds=seconds), tag, "1", message, True
        accept = at(0, "sshd", "Accepted publickey for ann from ::1 port 42 ssh2")
        other = at(1, "su", "pam_unix(su:session): session opened for user bob by (uid=0)")
        start = "Starting session: shell on pts/0 for ann from ::1 port 42 id 0"
        # A prompt session start refines the login without moving it.
        self.assertEqual(list(app["events"]([accept, other, at(2, "sshd", start)])),
                         [(since, "ann", "ssh-shell"), (other[0], "bob", "su")])
        # A late one is a separate access; the login stays as it was.
        self.assertEqual(list(app["events"]([accept, other, at(90000, "sshd", start)])),
                         [(since, "ann", "ssh"), (other[0], "bob", "su"),
                          (since + timedelta(seconds=90000), "ann", "ssh-shell")])

    def test_pam(self):
        services = ["su", "su-l", "sudo", "sudo-i", "gdm-password", "lightdm",
                    "sddm", "cron", "login", "runuser"]
        self.assertEqual(self.report([
            ("service", "8", "pam_unix(%s:session): session opened for user bob by ann(uid=1001)" % name)
            for name in services + ["systemd-user"]]), [("bob", name) for name in services])

    def test_sftp_and_failures(self):
        self.assertEqual(self.report([
            ("sshd", "1", "Failed password for bob from ::1 port 42 ssh2"),
            ("sudo", "2", "pam_unix(sudo:session): session closed for user root"),
            ("sudo", "3", "ann : COMMAND=echo pam_unix(su:session): session opened for user bad"),
            ("internal-sftp", "4", "session opened for local user ann from [::1]"),
            ("sftp-server", "5", "session opened for local user bob from [::1]")]),
            [("ann", "sftp"), ("bob", "sftp")])

    def test_rotations(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with gzip.open(directory / "auth.log.2.gz", "wt") as stream:
                stream.write("Dec 31 23:10:00 host su[34]: pam_unix(su:session): session opened for user root\n")
            (directory / "auth.log").write_text(
                "2024-12-19T13:00:00.000000+01:00 host sshd[12]: Accepted password for ann from ::1 port 22\n"
                "2024-12-19T11:59:59Z host sshd[13]: Accepted password for old from ::1 port 23\n"
                "Jan  1 10:01:02 host login: pam_unix(login:session): session opened for user bob\n")
            for path in directory.iterdir():
                os.utime(path, (now.timestamp(), now.timestamp()))
            rows = list(app["events"](app["files"](since, now, directory)))
            self.assertEqual([r[1] for r in rows], ["ann", "root", "bob"])
            self.assertEqual(rows[0][0], since)

    def test_default_cli(self):
        proc = MagicMock()
        proc.__enter__.return_value = proc
        proc.wait.return_value = 0
        proc.stdout = [json.dumps(dict(__REALTIME_TIMESTAMP=str(int(since.timestamp()*1e6)),
                                       SYSLOG_IDENTIFIER="sshd", _PID="1", _UID="0",
                                       MESSAGE="Accepted password for ann from ::1 port 42"))]
        out = io.StringIO()
        with patch("subprocess.Popen", return_value=proc) as call, patch("sys.argv", ["user_access"]), \
                patch.dict(app["main"].__globals__, datetime=MagicMock(wraps=datetime),
                           journal_start=lambda since: since), redirect_stdout(out):
            app["main"].__globals__["datetime"].now.return_value = now
            app["main"]()
            self.assertIn("--since=@%d" % since.timestamp(), call.call_args[0][0])
        self.assertEqual(out.getvalue(), "DATE_TIME\tUSER\tCHANNEL\n2024-12-19T12:00:00+00:00\tann\tssh\n")

    def test_journal_malformed_tags(self):
        stamp = str(int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp() * 1e6))
        def entry(message, **tags):
            return json.dumps(dict(__REALTIME_TIMESTAMP=stamp, _PID="1", _UID="0", MESSAGE=message, **tags))
        pam = "pam_unix(su:session): session opened for user bob by (uid=0)"
        lines = [entry("x", SYSLOG_IDENTIFIER=["sshd", "sudo"]), entry("x", SYSLOG_IDENTIFIER=[1, 65]),
                 entry("x", SYSLOG_IDENTIFIER=None), entry("x", _COMM=[1, 65]), entry("x", _COMM=None),
                 entry(pam, SYSLOG_IDENTIFIER=[1, 65]),
                 entry("Accepted password for ann from ::1 port 42", SYSLOG_IDENTIFIER="sshd")]
        for option in ("--source=journal", "--verbose", "--interactive", "--collapse"):
            proc = MagicMock(stdout=lines)
            proc.__enter__.return_value = proc
            proc.wait.return_value = 0
            out = io.StringIO()
            with patch("subprocess.Popen", return_value=proc), \
                    patch.dict(app["main"].__globals__, files=MagicMock(return_value=[]),
                               journal_start=lambda since: since), \
                    patch("sys.argv", ["user_access", option]), redirect_stdout(out):
                app["main"]()
            users = [line.split("\t")[1] for line in out.getvalue().splitlines()[1:]]
            self.assertEqual(users, [] if option == "--interactive" else ["bob", "ann"])

    def test_verified(self):
        pam = "pam_unix(%s:session): session opened for user root(uid=0) by %s(uid=%s)"
        accept = "Accepted password for ann from ::1 port 42"
        start = "Starting session: shell on pts/0 for %s from ::1 port 42 id 0"
        su, sudo, sshd = "/usr/bin/su", "/usr/bin/sudo", "/usr/sbin/sshd"
        good = [("0", None, accept), ("0", "/usr/sbin/cron", pam % ("cron", "", 0)),
                ("1001", su, pam % ("su-l", "ann", 1001)), ("1001", sudo, pam % ("sudo", "", 1001)),
                ("1001", sudo + " (deleted)", pam % ("sudo", "ann", 1001)),
                ("1001", sudo, " ann : PWD=/ ; USER=root ; COMMAND=/bin/true"),
                ("1001", sshd, start % "ann"),
                ("1001", "/usr/lib/openssh/sftp-server", "session opened for local user ann from [::1]")]
        bad = [(None, None, accept), ("1001", None, pam % ("su", "ann", 1001)),
               ("1001", "/usr/bin/logger", pam % ("su", "ann", 1001)),
               ("1001", "/home/ann/usr/bin/su", pam % ("su", "ann", 1001)),
               ("1001", su, pam % ("sshd", "ann", 1001)), ("1001", su, pam % ("su", "", 0)),
               ("1001", su, pam % ("su", "bob", 1001)), ("1001", su, pam % ("su", "bob", 1002)),
               ("1001", sudo, " bob : PWD=/ ; USER=root ; COMMAND=/bin/true"),
               ("1001", sshd, accept), ("1001", sshd, start % "root"),
               ("4242", su, pam % ("su", "", 4242))]
        def account(uid):
            return MagicMock(pw_name={1001: "ann", 1002: "bob"}[uid])
        with patch("pwd.getpwuid", account):
            for case in good:
                self.assertIs(app["verified"](*case), True, case)
            for case in bad:
                self.assertIs(app["verified"](*case), False, case)

    def test_forged_records(self):
        accept = "Accepted password for ann from ::1 port 42"
        start = "Starting session: shell on pts/0 for ann from ::1 port 42 id 0"
        pam = "pam_unix(%s:session): session opened for user %s by (uid=0)"
        real = [("sshd", "1", accept), ("sshd", "1", pam % ("sshd", "ann"))]
        # Forged records are marked, and never replace or suppress real ones.
        self.assertEqual(self.cli(real + [("sshd", "9", start, "forged")])[1:],
                         [["ann", "ssh"], ["ann", "ssh-shell-unverified"]])
        self.assertEqual(self.cli([("sshd", "1", accept, "forged"), real[1]])[1:],
                         [["ann", "ssh-unverified"], ["ann", "ssh"]])
        self.assertEqual(self.cli([("x", "1", pam % ("su", "root"), "forged")] * 6, "--collapse",
                                  "--exclude", "root:su:uid=0")[1:], [["root", "su-unverified"]] * 6)
        self.assertEqual(self.cli([("x", "1", pam % ("sudo", "root"), "forged")], "-i")[1:],
                         [["root", "sudo-unverified"]])
        self.assertEqual(self.cli([
            ("sudo", "1", " eve : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/fake", "forged"),
            ("sudo", "1", pam % ("sudo", "root")),
            ("CRON", "2", pam % ("cron", "root")), ("CRON", "3", "(root) CMD (real)"),
            ("CRON", "4", "(root) CMD (fake)", "forged")], "-v")[1:],
            [["root", "sudo", "uid=0", "-", "-"], ["root", "cron", "-", "-", "real"]])

    def test_journal_sender(self):
        entry = dict(__REALTIME_TIMESTAMP=str(int(since.timestamp() * 1e6)), _PID="1", _UID="1001",
                     _EXE="/usr/bin/logger", SYSLOG_IDENTIFIER="sshd",
                     MESSAGE="Accepted password for root from ::1 port 42")
        proc = MagicMock(stdout=[json.dumps(entry), json.dumps(dict(entry, _UID="0"))])
        proc.__enter__.return_value = proc
        proc.wait.return_value = 0
        with patch("subprocess.Popen", return_value=proc), \
                patch("pwd.getpwuid", return_value=MagicMock(pw_name="ann")):
            self.assertEqual([r[-1] for r in app["journal"](since, now)], [False, True])

    def test_journal_unavailable(self):
        out = io.StringIO()
        logs = MagicMock(return_value=[
            (datetime.now(timezone.utc) - timedelta(hours=1), "sudo", "8",
             "pam_unix(sudo:session): session opened for user root", True)])
        with patch("subprocess.Popen", side_effect=FileNotFoundError("no journalctl")), \
                patch.dict(app["main"].__globals__, files=logs), \
                patch("sys.argv", ["user_access", "7"]), \
                redirect_stdout(out), redirect_stderr(io.StringIO()):
            app["main"]()
        start, end = logs.call_args[0]
        self.assertEqual(end - start, timedelta(days=8))  # Includes the look-back.
        self.assertIn("\troot\tsudo\n", out.getvalue())

    def combined(self, journal, start, files, *args):
        """Run a 10-day report. Times are in days before the end."""
        end = datetime.now(timezone.utc)
        def records(items):
            return [(end - timedelta(days=days), tag, pid, msg, True) for days, tag, pid, msg in items]
        out, err = io.StringIO(), io.StringIO()
        logs = files if isinstance(files, Exception) else [records(files)]
        with patch.dict(app["main"].__globals__, journal=MagicMock(return_value=records(journal)),
                        journal_start=lambda since: start and max(since, end - timedelta(days=start)),
                        files=MagicMock(side_effect=logs)), \
                patch("sys.argv", ["user_access", "10", *args]), redirect_stdout(out), redirect_stderr(err):
            app["main"]()
        return [line.split("\t")[1] for line in out.getvalue().splitlines()[1:]], err.getvalue()

    def test_journal_gap(self):
        def ssh(days, user, pid="1"):
            return days, "sshd", pid, "Accepted password for %s from ::1 port 42" % user
        journal = [ssh(1, "new")]
        logs = [ssh(10.5, "ancient"), ssh(8, "old"), ssh(1, "new")]
        users, err = self.combined(journal, 2, logs)
        self.assertEqual(users, ["old", "new"])
        self.assertIn("Note:", err)
        self.assertNotIn("Warning", err)
        # auth.log is not needed when the journal covers the whole period.
        self.assertEqual(self.combined(journal, 11, AssertionError()), (["new"], ""))
        # Report whatever remains uncovered.
        users, err = self.combined(journal, 2, logs[1:])
        self.assertEqual(users, ["old", "new"])
        self.assertIn("Warning: no logs found", err)
        for error in (FileNotFoundError(), PermissionError()):
            users, err = self.combined(journal, 2, error)
            self.assertEqual(users, ["new"])
            self.assertIn("Warning: no logs found", err)
        users, err = self.combined(journal, 2, AssertionError(), "--source", "journal")
        self.assertEqual(users, ["new"])
        self.assertIn("Warning: no logs found", err)
        # An empty journal leaves everything to auth.log.
        self.assertEqual(self.combined([], None, logs)[0], ["old", "new"])
        # The same message in both logs near the boundary counts once, and
        # older user journals only add what auth.log does not cover.
        second = 1 / 86400
        users, _ = self.combined([ssh(9, "kept"), ssh(5, "both"), ssh(2 - second / 2, "edge")], 2,
                                 [ssh(8, "old"), ssh(5, "both"), ssh(2 + second / 2, "edge"),
                                  ssh(2 + second / 2, "edge", "7")])
        self.assertEqual(users, ["kept", "old", "both", "edge", "edge"])

    def test_journal_start(self):
        def start(*days):
            procs = []
            for day in days:
                line = "" if day is None else json.dumps(dict(
                    __REALTIME_TIMESTAMP=str(int((since + timedelta(days=day)).timestamp() * 1e6))))
                procs.append(MagicMock(stdout=io.StringIO(line)))
                procs[-1].__enter__.return_value = procs[-1]
            with patch("subprocess.Popen", side_effect=procs):
                return app["journal_start"](since)
        self.assertEqual(start(-0.1, 0.1), since)
        self.assertEqual(start(None, 5), since + timedelta(days=5))
        self.assertEqual(start(-900, 5), since + timedelta(days=5))  # Wrong clock or a hole.
        self.assertIsNone(start(None, None))

    def test_login_record_files(self):
        def utmp(kind, line, user, host, addr=b"", big=False, when=now):
            return struct.pack("=hxxi32s4s32s256shh" + ("qqq" if big else "iii") + "16s20x" + ("4x" if big else ""),
                               kind, 9, line, b"", user, host, 0, 0, 0,
                               int(when.timestamp()) - 60, 5, addr)
        stamp = now - timedelta(seconds=60) + timedelta(microseconds=5)
        v4, v6 = bytes([192, 0, 2, 1]), bytes.fromhex("20010db8" + "0" * 23 + "1")
        expected = [(stamp, "ann", "pts/0", "192.0.2.1", ""), (stamp, "bob", "pts/1", "2001:db8::1", ""),
                    (stamp, "joe", "tty1", "", "")]
        with tempfile.TemporaryDirectory() as tmp:
            path, packed, db = Path(tmp, "wtmp"), Path(tmp, "wtmp.1.gz"), Path(tmp, "wtmp.db")
            for big in (False, True):
                data = b"".join([
                    utmp(2, b"~", b"reboot", b"6.1", big=big), utmp(7, b"pts/0", b"ann", b"192.0.2.1", v4, big),
                    utmp(8, b"pts/0", b"", b"", big=big), utmp(7, b"pts/1", b"bob", b"host.example", v6, big),
                    utmp(7, b"tty1", b"joe", b"", big=big), utmp(7, b"pts/2", b"eve", b"192.0.2.9", big=big),
                    utmp(7, b"pts/3", b"old", b"", v4, big, since)])
                self.assertEqual(len(data), 7 * (400 if big else 384))
                path.write_bytes(data + b"torn")
                with gzip.open(packed, "wb") as stream:
                    stream.write(data)
                for file in (path, packed):
                    os.utime(file, (now.timestamp(), now.timestamp()))
                self.assertEqual(read_logins(since, now, [path]), expected)
                self.assertEqual(read_logins(since, now, [path, packed]), expected)
            micros = int(now.timestamp()) * 1000000 - 60000000 + 5
            database = sqlite3.connect(str(db))
            database.execute("CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT, "
                             "Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)")
            database.executemany(
                "INSERT INTO wtmp(Type, User, Login, TTY, RemoteHost, Service) VALUES(?, ?, ?, ?, ?, ?)",
                [(1, "reboot", micros, "~", "6.12", None), (3, "ann", micros, "pts/0", "192.0.2.1", None),
                 (3, "cat", micros, "pts/5", None, "su-l"), (3, "eve", micros, "pts/2", "tmux(12).%0", None),
                 (3, "eve", micros, "pts/4", ":0", None), (3, "zed", micros, "pts/6", "::1", None)])
            database.commit()
            database.close()
            # The login present in both formats counts once.
            os.utime(db, (now.timestamp(), now.timestamp()))
            self.assertEqual(read_logins(since, now, [path, db]), sorted(expected + [
                (stamp, "cat", "pts/5", "", "su-l"), (stamp, "zed", "pts/6", "::1", "")]))
            db.write_bytes(b"SQLite format 3\0broken")
            packed.write_bytes(packed.read_bytes()[:50])
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(read_logins(since, now, [db, packed, path, Path(tmp, "none")]), expected)
            self.assertEqual(err.getvalue().count("Cannot read login records"), 2)

    def test_login_records(self):
        def at(seconds):
            return since + timedelta(seconds=seconds)
        def report(records, logins, covered=since, **options):
            records = [(at(s), tag, "1", msg, not forged) for s, tag, msg, *forged in records]
            logins = [(at(s), *rest) for s, *rest in logins]
            return [((stamp - since).total_seconds(), user, channel) for stamp, user, channel, *_ in
                    app["events"](records, logins=logins, covered=covered, **options)]
        def accept(seconds, user="ann", host="192.0.2.1", *forged):
            return (seconds, "sshd", "Accepted password for %s from %s port 42" % (user, host), *forged)
        ssh = (1, "ann", "pts/0", "192.0.2.1", "")
        # A terminal identifies the session, so --interactive can show it.
        self.assertEqual(report([accept(0)], [ssh], interactive=True), [(0, "ann", "ssh-tty")])
        self.assertEqual(report([accept(0)], [], interactive=True), [])
        # A host name matches by user and time; an address must be equal.
        self.assertEqual(report([accept(0)], [(1, "ann", "pts/0", "host.example", "")]), [(0, "ann", "ssh-tty")])
        self.assertEqual(report([accept(0, host="::ffff:192.0.2.1")], [ssh]), [(0, "ann", "ssh-tty")])
        other = [(0, "ann", "ssh"), (1, "ann", "login-record")]
        self.assertEqual(report([accept(0, host="192.0.2.2")], [ssh]), other)
        # The closest login gets the terminal; a second one on the connection is separate.
        self.assertEqual(report([accept(0), accept(5)], [(6, *ssh[1:])]), [(0, "ann", "ssh"), (5, "ann", "ssh-tty")])
        self.assertEqual(report([accept(0)], [ssh, (2, *ssh[1:])]), [(0, "ann", "ssh-tty"), (2, "ann", "login-record")])
        # Late, unlogged, other users' and forged logins do not match.
        self.assertEqual(report([accept(0)], [(100, *ssh[1:])]), [(0, "ann", "ssh"), (100, "ann", "login-record")])
        self.assertEqual(report([accept(0, "bob")], [ssh]), [(0, "bob", "ssh"), (1, "ann", "login-record")])
        self.assertEqual(report([accept(0, "ann", "192.0.2.1", "forged")], [ssh]),
                         [(0, "ann", "ssh-unverified"), (1, "ann", "login-record")])
        # Known session types stay as they are.
        start = (0.5, "sshd", "Starting session: command on pts/0 for ann from 192.0.2.1 port 42 id 0")
        self.assertEqual(report([accept(0), start], [ssh]), [(0, "ann", "ssh-command")])
        # Local logins and su only fill periods without logs.
        local = [(1, "joe", "tty1", "", ""), (2, "bob", "pts/3", "", "su-l"), (3, "ann", "ssh", "192.0.2.1", "sshd"),
                 (4, "ann", "tty2", "", "systemd-user")]
        self.assertEqual(report([], local), [])
        self.assertEqual(report([], local, covered=at(9)),
                         [(1, "joe", "login-record"), (2, "bob", "su-l"), (3, "ann", "ssh")])

    def test_login_records_cli(self):
        end = datetime.now(timezone.utc)
        logins = MagicMock(return_value=[(end - timedelta(days=5), "joe", "tty1", "", "")])
        with patch.dict(app["main"].__globals__, login_records=logins):
            users, err = self.combined([(1, "su", "1", "pam_unix(su:session): session opened for user bob")],
                                       2, FileNotFoundError())
            self.assertEqual(users, ["joe", "bob"])
            self.assertIn("Only login records cover that period", err)
            logins.reset_mock()
            self.combined([], 2, [], "--source", "journal")
            logins.assert_not_called()

    def test_damaged_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            line = b"2024-12-31T10:00:00Z host sshd[1]: Accepted password for ann from ::1 port 4\n"
            data = gzip.compress(line * 5000)
            Path(tmp, "auth.log").write_bytes(line)
            Path(tmp, "auth.log.2.gz").write_bytes(data[:12] + b"\xff" * 8 + data[20:])
            Path(tmp, "auth.log.3.gz").write_bytes(data[:20])
            Path(tmp, "auth.log.4.gz").write_bytes(b"not gzip")
            for path in Path(tmp).iterdir():
                os.utime(path, (now.timestamp(), now.timestamp()))
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertGreaterEqual(len(list(app["files"](since, now, Path(tmp)))), 1)
            self.assertEqual(err.getvalue().count("Damaged log"), 3)

    def test_invalid_days(self):
        for value in ("0", "-1", "no"):
            with patch("sys.argv", ["user_access", value]), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                app["main"]()
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
