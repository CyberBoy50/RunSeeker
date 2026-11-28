#!/usr/bin/env python3
"""Tests for RunSeeker -- userspace runtime monitor.

Rule-engine tests use synthetic process/connection data built with
runseeker.make_process / make_connection, so they never depend on the
live machine state. Collector tests build a fake /proc tree in a
temporary directory. Fixture files live in fixtures/.
"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import runseeker

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "fixtures")


def proc(pid=1000, **kw):
    kw.setdefault("name", "myapp")
    kw.setdefault("exe", "/usr/bin/myapp")
    kw.setdefault("cmdline", "/usr/bin/myapp --serve")
    kw.setdefault("age_seconds", 3600)
    return runseeker.make_process(pid, **kw)


def conn(pid=1000, **kw):
    kw.setdefault("remote_ip", "93.184.216.34")
    kw.setdefault("remote_port", 443)
    kw.setdefault("state", "ESTABLISHED")
    return runseeker.make_connection(pid=pid, **kw)


def findings_for_rule(findings, rule_id):
    return [f for f in findings if f["rule_id"] == rule_id]


# ------------------------------------------------------------- IP helpers

class TestIsPrivateIp(unittest.TestCase):
    def test_loopback_is_private(self):
        self.assertTrue(runseeker.is_private_ip("127.0.0.1"))
        self.assertTrue(runseeker.is_private_ip("::1"))

    def test_rfc1918_ranges_are_private(self):
        for ip in ("10.0.0.1", "172.16.0.5", "172.31.255.255",
                   "192.168.1.5"):
            self.assertTrue(runseeker.is_private_ip(ip), ip)

    def test_public_ips_are_external(self):
        for ip in ("8.8.8.8", "93.184.216.34", "1.1.1.1"):
            self.assertFalse(runseeker.is_private_ip(ip), ip)

    def test_garbage_is_treated_as_external(self):
        self.assertFalse(runseeker.is_private_ip("not-an-ip"))
        self.assertFalse(runseeker.is_private_ip(""))


class TestHexParsing(unittest.TestCase):
    def test_ipv4_loopback(self):
        self.assertEqual(runseeker._parse_hex_ip("0100007F"), "127.0.0.1")

    def test_ipv4_public(self):
        self.assertEqual(runseeker._parse_hex_ip("08080808"), "8.8.8.8")
        self.assertEqual(runseeker._parse_hex_ip("22D8B85D"),
                         "93.184.216.34")

    def test_hex_addr_splits_port(self):
        ip, port = runseeker._parse_hex_addr("0100007F:1F90")
        self.assertEqual((ip, port), ("127.0.0.1", 8080))

    def test_garbage_hex_returns_raw(self):
        self.assertEqual(runseeker._parse_hex_ip("zzzz"), "zzzz")
        ip, port = runseeker._parse_hex_addr("no-colon-here")
        self.assertEqual((ip, port), ("no-colon-here", 0))


# ------------------------------------------------------- /proc/net parsing

class TestParseProcNetLine(unittest.TestCase):
    def test_header_line_returns_none(self):
        line = ("  sl  local_address rem_address   st tx_queue rx_queue "
                "tr tm->when retrnsmt   uid  timeout inode")
        self.assertIsNone(runseeker.parse_proc_net_line(line, "tcp"))

    def test_blank_and_short_lines_return_none(self):
        self.assertIsNone(runseeker.parse_proc_net_line("", "tcp"))
        self.assertIsNone(runseeker.parse_proc_net_line("  0: 0100007F",
                                                        "tcp"))

    def test_listen_line(self):
        line = ("   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 "
                "00:00000000 00000000  1000        0 12345 1 "
                "0000000000000000 100 0 0 10 0")
        c = runseeker.parse_proc_net_line(line, "tcp")
        self.assertEqual(c["local_ip"], "127.0.0.1")
        self.assertEqual(c["local_port"], 8080)
        self.assertEqual(c["remote_ip"], "0.0.0.0")
        self.assertEqual(c["state"], "LISTEN")
        self.assertEqual(c["inode"], 12345)
        self.assertEqual(c["uid"], 1000)
        self.assertIsNone(c["pid"])

    def test_established_line(self):
        line = ("   1: 0A01A8C0:B26E 22D8B85D:01BB 01 00000000:00000000 "
                "00:00000000 00000000  1000        0 12346 1 "
                "0000000000000000 100 0 0 10 0")
        c = runseeker.parse_proc_net_line(line, "tcp")
        self.assertEqual(c["local_ip"], "192.168.1.10")
        self.assertEqual(c["local_port"], 45678)
        self.assertEqual(c["remote_ip"], "93.184.216.34")
        self.assertEqual(c["remote_port"], 443)
        self.assertEqual(c["state"], "ESTABLISHED")

class TestFixtureTcp(unittest.TestCase):
    def test_fixture_parses_to_three_connections(self):
        path = os.path.join(FIXTURES, "sample-tcp.txt")
        with open(path) as fh:
            lines = fh.read().splitlines()
        conns = [runseeker.parse_proc_net_line(l, "tcp") for l in lines]
        conns = [c for c in conns if c is not None]
        self.assertEqual(len(conns), 3)
        states = {c["state"] for c in conns}
        self.assertIn("LISTEN", states)
        self.assertIn("ESTABLISHED", states)
        ports = {c["remote_port"] for c in conns}
        self.assertIn(443, ports)
        self.assertIn(4444, ports)


# --------------------------------------------------------- fake /proc tree

def build_fake_proc(root, procs=(), tcp_lines=(), btime_age=3600):
    """Create a minimal fake /proc tree. `procs` is a list of dicts with
    keys pid, name, ppid, state, start_ticks, exe (symlink target or
    None), cmdline, uid."""
    import time as _time
    os.makedirs(os.path.join(root, "net"), exist_ok=True)
    with open(os.path.join(root, "stat"), "w") as fh:
        fh.write("btime %d\n" % int(_time.time() - btime_age))
    for p in procs:
        pid_dir = os.path.join(root, str(p["pid"]))
        os.makedirs(pid_dir, exist_ok=True)
        fields = [p.get("state", "S"), p.get("ppid", 1), 100, 100, 0, -1,
                  4194304, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 1, 0,
                  p.get("start_ticks", 100)]
        stat = "%d (%s) %s\n" % (p["pid"], p.get("name", "test"),
                                 " ".join(str(f) for f in fields))
        with open(os.path.join(pid_dir, "stat"), "w") as fh:
            fh.write(stat)
        with open(os.path.join(pid_dir, "status"), "w") as fh:
            fh.write("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n"
                     % (p.get("name", "test"), p.get("uid", 1000),
                        p.get("uid", 1000), p.get("uid", 1000),
                        p.get("uid", 1000)))
        with open(os.path.join(pid_dir, "cmdline"), "w") as fh:
            fh.write(p.get("cmdline", "").replace(" ", "\x00"))
        if p.get("exe"):
            try:
                os.symlink(p["exe"], os.path.join(pid_dir, "exe"))
            except OSError:
                pass
    with open(os.path.join(root, "net", "tcp"), "w") as fh:
        fh.write("  sl  local_address rem_address   st tx_queue rx_queue "
                 "tr tm->when retrnsmt   uid  timeout inode\n")
        for line in tcp_lines:
            fh.write(line + "\n")


class TestCollectProcessesFakeProc(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_processes_found_with_fields(self):
        build_fake_proc(self.tmp, procs=[
            {"pid": 42, "name": "my app", "ppid": 1, "start_ticks": 100,
             "exe": "/usr/bin/myapp", "cmdline": "/usr/bin/myapp --serve",
             "uid": 1000},
        ])
        procs = runseeker.collect_processes(self.tmp)
        self.assertEqual(len(procs), 1)
        p = procs[0]
        self.assertEqual(p["pid"], 42)
        self.assertEqual(p["name"], "my app")
        self.assertEqual(p["exe"], "/usr/bin/myapp")
        self.assertEqual(p["cmdline"], "/usr/bin/myapp --serve")
        self.assertEqual(p["uid"], 1000)
        self.assertIsNotNone(p["age_seconds"])

    def test_malformed_stat_skipped_not_crash(self):
        build_fake_proc(self.tmp, procs=[
            {"pid": 9, "name": "good", "exe": "/usr/bin/good"},
        ])
        os.makedirs(os.path.join(self.tmp, "10"), exist_ok=True)
        with open(os.path.join(self.tmp, "10", "stat"), "w") as fh:
            fh.write("this is not a stat line\n")
        procs = runseeker.collect_processes(self.tmp)
        self.assertEqual([p["pid"] for p in procs], [9])

    def test_empty_proc_root_returns_empty(self):
        build_fake_proc(self.tmp)
        self.assertEqual(runseeker.collect_processes(self.tmp), [])

    def test_missing_proc_root_does_not_raise(self):
        result = runseeker.collect_processes("/definitely/not/a/proc")
        self.assertIsInstance(result, list)


class TestCollectConnectionsFakeProc(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inode_mapped_to_pid(self):
        line = ("   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 "
                "00:00000000 00000000  1000        0 555 1 "
                "0000000000000000 100 0 0 10 0")
        build_fake_proc(self.tmp, procs=[
            {"pid": 42, "name": "web", "exe": "/usr/bin/web"},
        ], tcp_lines=[line])
        fd_dir = os.path.join(self.tmp, "42", "fd")
        os.makedirs(fd_dir, exist_ok=True)
        os.symlink("socket:[555]", os.path.join(fd_dir, "3"))
        conns = runseeker.collect_connections(self.tmp)
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["pid"], 42)
        self.assertEqual(conns[0]["state"], "LISTEN")

    def test_empty_net_returns_empty(self):
        build_fake_proc(self.tmp)
        self.assertEqual(runseeker.collect_connections(self.tmp), [])


# ------------------------------------------------------------- rule engine

class TestAnalyzeRules(unittest.TestCase):
    def test_clean_snapshot_no_findings(self):
        p = proc()
        c = conn(pid=1000, remote_ip="93.184.216.34", remote_port=443)
        c2 = conn(pid=1000, remote_ip="127.0.0.1", remote_port=8080,
                  local_port=8080, local_ip="127.0.0.1", state="LISTEN")
        self.assertEqual(runseeker.analyze([p], [c, c2]), [])

    def test_rs001_deleted_executable_is_high(self):
        p = proc(exe="/tmp/evil (deleted)")
        found = findings_for_rule(runseeker.analyze([p], []), "RS-001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "High")
        self.assertIn("deleted", found[0]["explanation"].lower())

    def test_rs002_tmp_path_is_high(self):
        p = proc(exe="/tmp/miner", cmdline="/tmp/miner")
        found = findings_for_rule(runseeker.analyze([p], []), "RS-002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "High")

    def test_rs002_system_path_not_flagged(self):
        p = proc(exe="/usr/bin/myapp")
        self.assertEqual(findings_for_rule(
            runseeker.analyze([p], []), "RS-002"), [])

    def test_rs003_short_lived_with_external_conn_is_high(self):
        p = proc(age_seconds=12)
        c = conn(pid=1000)
        found = findings_for_rule(runseeker.analyze([p], [c]), "RS-003")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "High")

    def test_rs003_old_process_not_flagged(self):
        p = proc(age_seconds=3600)
        self.assertEqual(findings_for_rule(
            runseeker.analyze([p], [conn()]), "RS-003"), [])

    def test_rs004_unusual_listen_port(self):
        p = proc()
        c = conn(pid=1000, local_ip="127.0.0.1", local_port=31337,
                 remote_ip="0.0.0.0", remote_port=0, state="LISTEN")
        found = findings_for_rule(runseeker.analyze([p], [c]), "RS-004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Medium")

    def test_rs005_high_connection_count(self):
        p = proc()
        conns = [conn(pid=1000, local_port=40000 + i) for i in range(25)]
        found = findings_for_rule(runseeker.analyze([p], conns), "RS-005")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Medium")

    def test_rs006_many_distinct_external_ips(self):
        p = proc()
        conns = [conn(pid=1000, remote_ip="45.1.2.%d" % i)
                 for i in range(1, 7)]
        found = findings_for_rule(runseeker.analyze([p], conns), "RS-006")
        self.assertEqual(len(found), 1)

    def test_rs007_no_exe_no_cmdline_is_low(self):
        p = proc(exe="", cmdline="")
        found = findings_for_rule(runseeker.analyze([p], []), "RS-007")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Low")

    def test_rs008_external_unusual_remote_port(self):
        p = proc()
        c = conn(remote_port=4444)
        found = findings_for_rule(runseeker.analyze([p], [c]), "RS-008")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Medium")

    def test_rs008_external_443_not_flagged(self):
        p = proc()
        self.assertEqual(findings_for_rule(
            runseeker.analyze([p], [conn(remote_port=443)]), "RS-008"), [])

    def test_rs009_listen_on_all_interfaces(self):
        p = proc()
        c = conn(pid=1000, local_ip="0.0.0.0", local_port=8000,
                 remote_ip="0.0.0.0", remote_port=0, state="LISTEN")
        found = findings_for_rule(runseeker.analyze([p], [c]), "RS-009")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Low")

    def test_rs010_masquerading_system_name(self):
        p = proc(name="sshd", exe="/tmp/sshd", cmdline="/tmp/sshd")
        found = findings_for_rule(runseeker.analyze([p], []), "RS-010")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "High")

    def test_rs010_real_sshd_not_flagged(self):
        p = proc(name="sshd", exe="/usr/sbin/sshd",
                 cmdline="/usr/sbin/sshd")
        self.assertEqual(findings_for_rule(
            runseeker.analyze([p], []), "RS-010"), [])

    def test_rs011_suspicious_token_in_cmdline(self):
        p = proc(name="worker", cmdline="/opt/worker xmrig --donate-level 0")
        found = findings_for_rule(runseeker.analyze([p], []), "RS-011")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Medium")

    def test_rs012_orphan_from_home_dir(self):
        p = proc(exe="/home/user/.config/agent", ppid=1)
        found = findings_for_rule(runseeker.analyze([p], []), "RS-012")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Low")

    def test_kernel_threads_skipped(self):
        p = proc(exe="/tmp/evil (deleted)")
        p["is_kernel_thread"] = True
        self.assertEqual(runseeker.analyze([p], []), [])

    def test_unknown_process_external_conn_flagged_low(self):
        c = conn(pid=None, remote_port=4444)
        found = findings_for_rule(runseeker.analyze([], [c]), "RS-008")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "Low")
        self.assertIsNone(found[0]["pid"])

    def test_findings_sorted_high_first(self):
        p_low = proc(pid=1, exe="", cmdline="")
        p_high = proc(pid=2, exe="/tmp/x (deleted)")
        found = runseeker.analyze([p_low, p_high], [])
        self.assertEqual(found[0]["severity"], "High")
        self.assertEqual(found[-1]["severity"], "Low")

    def test_every_finding_has_explanation_and_recommendation(self):
        p = proc(pid=5, name="xmrig", exe="/tmp/xmrig (deleted)",
                 cmdline="xmrig", age_seconds=5, ppid=1)
        c = conn(pid=5, remote_port=4444)
        for f in runseeker.analyze([p], [c]):
            self.assertTrue(f["explanation"])
            self.assertTrue(f["recommendation"])
            self.assertTrue(f["evidence"])
            self.assertIn(f["severity"], ("High", "Medium", "Low"))

    def test_fixture_processes_produce_expected_rules(self):
        path = os.path.join(FIXTURES, "sample-processes.json")
        with open(path) as fh:
            raw = json.load(fh)
        procs = []
        for item in raw:
            data = {k: v for k, v in item.items()
                    if k != "is_kernel_thread"}
            procs.append(runseeker.make_process(**data))
        found = runseeker.analyze(procs, [])
        rule_ids = {f["rule_id"] for f in found}
        self.assertIn("RS-001", rule_ids)
        self.assertIn("RS-002", rule_ids)
        self.assertIn("RS-011", rule_ids)


# ------------------------------------------------------------- reports / CLI

class TestReports(unittest.TestCase):
    def test_summarize_counts(self):
        findings = [
            {"severity": "High"}, {"severity": "High"},
            {"severity": "Medium"}, {"severity": "Low"},
        ]
        counts = runseeker.summarize(findings)
        self.assertEqual(counts, {"High": 2, "Medium": 1, "Low": 1,
                                  "total": 4})

    def test_format_text_clean_report(self):
        report = runseeker.run_scan(proc_root="/nonexistent-proc-root-xyz")
        text = runseeker.format_text(report)
        self.assertIn("Processes:", text)
        self.assertIn("Findings: 0", text)

    def test_render_saved_report_text(self):
        report = {"tool": "RunSeeker", "version": runseeker.VERSION,
                  "hostname": "h", "generated_at": "2026-01-01T00:00:00Z",
                  "summary": {"processes": 1, "connections": 0,
                              "findings": {"High": 1, "Medium": 0,
                                           "Low": 0, "total": 1}},
                  "findings": [runseeker._finding(
                      "RS-001", "t", "High", 5, "x", "e", "why", "do")],
                  "processes": [], "connections": []}
        text = runseeker.render_saved_report(report, "text")
        self.assertIn("[High] RS-001", text)
        self.assertIn("Why it matters: why", text)


class TestWatch(unittest.TestCase):
    def test_watch_static_snapshot_no_new_processes(self):
        tmp = tempfile.mkdtemp()
        try:
            build_fake_proc(tmp, procs=[
                {"pid": 42, "name": "web", "exe": "/usr/bin/web"},
            ])
            report = runseeker.run_watch(times=2, interval=0,
                                         proc_root=tmp, sleep=lambda s: None)
            self.assertEqual(report["summary"]["rounds"], 2)
            self.assertEqual(report["summary"]["new_processes_total"], 0)
            self.assertEqual(report["summary"]["gone_pids_total"], 0)
            self.assertEqual(len(report["rounds"]), 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_watch_detects_new_and_gone_processes(self):
        first = {"tool": "RunSeeker", "version": runseeker.VERSION,
                 "hostname": "h", "generated_at": "x",
                 "summary": {"processes": 1, "connections": 0,
                             "findings": {"High": 0, "Medium": 0,
                                          "Low": 0, "total": 0}},
                 "findings": [], "processes": [proc(pid=1)],
                 "connections": []}
        second = dict(first)
        second = json.loads(json.dumps(first))
        second["processes"] = [proc(pid=2)]
        with mock.patch.object(runseeker, "run_scan",
                               side_effect=[first, second]):
            report = runseeker.run_watch(times=2, interval=0,
                                         sleep=lambda s: None)
        self.assertEqual(report["rounds"][1]["new_processes"][0]["pid"], 2)
        self.assertEqual(report["rounds"][1]["gone_pids"], [1])


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        build_fake_proc(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = runseeker.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_scan_json_stdout_is_pure_json(self):
        code, out, _ = self._run_main(
            ["scan", "--proc-root", self.tmp, "--format", "json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["tool"], "RunSeeker")
        self.assertEqual(parsed["summary"]["processes"], 0)

    def test_scan_text_goes_to_stdout_banner_to_stderr(self):
        code, out, err = self._run_main(["scan", "--proc-root", self.tmp])
        self.assertEqual(code, 0)
        self.assertIn("RunSeeker", err)
        self.assertIn("Findings: 0", out)

    def test_scan_returns_2_on_high_finding(self):
        build_fake_proc(self.tmp, procs=[
            {"pid": 7, "name": "evil", "exe": "/tmp/evil (deleted)"},
        ])
        code, _, _ = self._run_main(["scan", "--proc-root", self.tmp])
        self.assertEqual(code, 2)

    def test_scan_output_file_written(self):
        path = os.path.join(self.tmp, "out.json")
        code, _, _ = self._run_main(
            ["scan", "--proc-root", self.tmp, "--format", "json",
             "--output", path])
        self.assertEqual(code, 0)
        with open(path) as fh:
            parsed = json.load(fh)
        self.assertEqual(parsed["tool"], "RunSeeker")

    def test_watch_cli_runs(self):
        code, out, _ = self._run_main(
            ["watch", "--times", "2", "--interval", "0",
             "--proc-root", self.tmp])
        self.assertEqual(code, 0)
        self.assertIn("Watch: 2 rounds", out)

    def test_report_rerenders_saved_json(self):
        saved = runseeker.run_scan(proc_root=self.tmp)
        path = os.path.join(self.tmp, "saved.json")
        with open(path, "w") as fh:
            json.dump(saved, fh)
        code, out, _ = self._run_main(["report", "--input", path])
        self.assertEqual(code, 0)
        self.assertIn("Processes: 0", out)

    def test_report_missing_input_returns_1(self):
        code, _, _ = self._run_main(["report", "--input", "/no/such/file"])
        self.assertEqual(code, 1)

    def test_invalid_max_connections_exits(self):
        with self.assertRaises(SystemExit):
            runseeker.main(["scan", "--max-connections", "0"])


if __name__ == "__main__":
    unittest.main()
