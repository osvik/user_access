from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import gzip
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch, MagicMock

app = runpy.run_path(str(Path(__file__).with_name("user_access")))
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
        with patch.dict(app["main"].__globals__, journal=MagicMock(return_value=logs)), \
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
            ("PWD=/very/long/path/moved/the/rest/to/another/message", "-")]
        for user in ("ann", "root"):  # sudo and PAM may disagree about the caller.
            for record, command in cases:
                messages = [("sudo", "1", "%s : TTY=pts/0 ; %s" % (user, record)), ("sudo", "1", pam)]
                self.assertEqual(self.cli(messages, "-iv")[1:], [["root", "sudo", "ann", "-", command]])
        for record in ("PWD=/a ; TTY=pts/0 ; USER=root ; COMMAND=x", "TTY=unknown ; PWD=/ ; USER=root ; COMMAND=x",
                       "3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=x"):
            self.assertEqual(self.cli([("sudo", "1", "ann : " + record), ("sudo", "1", pam)], "-i")[1:], [])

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
                patch.dict(app["main"].__globals__, datetime=MagicMock(wraps=datetime)), redirect_stdout(out):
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
                    patch.dict(app["main"].__globals__, files=MagicMock(return_value=[])), \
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
            (since, "sudo", "8", "pam_unix(sudo:session): session opened for user root", True)])
        with patch("subprocess.Popen", side_effect=FileNotFoundError("no journalctl")), \
                patch.dict(app["main"].__globals__, files=logs), \
                patch("sys.argv", ["user_access", "7"]), \
                redirect_stdout(out), redirect_stderr(io.StringIO()):
            app["main"]()
        start, end = logs.call_args[0]
        self.assertEqual(end - start, timedelta(days=7))
        self.assertIn("\troot\tsudo\n", out.getvalue())

    def test_invalid_days(self):
        for value in ("0", "-1", "no"):
            with patch("sys.argv", ["user_access", value]), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                app["main"]()
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
