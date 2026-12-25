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
