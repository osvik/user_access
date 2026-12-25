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

app = runpy.run_path(str(Path(__file__).with_name("user_acess")))
now = datetime(2025, 1, 2, 12, tzinfo=timezone.utc)
since = now - timedelta(days=14)


class ReportTests(unittest.TestCase):
    def report(self, messages):
        records = [(since + timedelta(seconds=i), tag, pid, msg)
                   for i, (tag, pid, msg) in enumerate(messages)]
        return [(user, channel) for _, user, channel in app["events"](
            app["candidates"](reversed(records)))]

    def cli(self, messages, *args):
        logs = [(since + timedelta(seconds=i), tag, pid, msg)
                for i, (tag, pid, msg) in enumerate(messages)]
        out = io.StringIO()
        with patch.dict(app["main"].__globals__, journal=MagicMock(return_value=logs)), \
                patch("sys.argv", ["user_acess", "--source", "journal", *args]), redirect_stdout(out):
            app["main"]()
        return [line.split("\t")[1:] for line in out.getvalue().splitlines()]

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
                                       SYSLOG_IDENTIFIER="sshd", _PID="1",
                                       MESSAGE="Accepted password for ann from ::1 port 42"))]
        out = io.StringIO()
        with patch("subprocess.Popen", return_value=proc) as call, patch("sys.argv", ["user_acess"]), \
                patch.dict(app["main"].__globals__, datetime=MagicMock(wraps=datetime)), redirect_stdout(out):
            app["main"].__globals__["datetime"].now.return_value = now
            app["main"]()
            self.assertIn("--since=@%d" % since.timestamp(), call.call_args[0][0])
        self.assertEqual(out.getvalue(), "DATE_TIME\tUSER\tCHANNEL\n2024-12-19T12:00:00+00:00\tann\tssh\n")

    def test_journal_unavailable(self):
        out = io.StringIO()
        logs = MagicMock(return_value=[
            (since, "sudo", "8", "pam_unix(sudo:session): session opened for user root")])
        with patch("subprocess.Popen", side_effect=FileNotFoundError("no journalctl")), \
                patch.dict(app["main"].__globals__, files=logs), \
                patch("sys.argv", ["user_acess", "7"]), \
                redirect_stdout(out), redirect_stderr(io.StringIO()):
            app["main"]()
        start, end = logs.call_args[0]
        self.assertEqual(end - start, timedelta(days=7))
        self.assertIn("\troot\tsudo\n", out.getvalue())

    def test_invalid_days(self):
        for value in ("0", "-1", "no"):
            with patch("sys.argv", ["user_acess", value]), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                app["main"]()
            self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
