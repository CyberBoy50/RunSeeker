#!/usr/bin/env python3
"""
RunSeeker v1.0.0 -- userspace runtime monitor.

An original, from-scratch upgrade of the *idea* behind shirudo
(shirudo-dev/shirudo, BSD-2-Clause, https://github.com/shirudo-dev/shirudo)
-- the eBPF-based security platform for Linux from OpenAI and Cisco that
observes process executions, network activity and privilege changes and
ships signed micropatches ("upatches") to block vulnerable paths at
runtime. RunSeeker is NOT a copy of shirudo: shirudo is C/eBPF, needs a
patched kernel and a TPM 2.0, and enforces signed BPF loads. RunSeeker
is pure Python, standard library only, and works entirely in userspace
with no kernel module, no eBPF, no root and no special hardware:

  * snapshot running processes (via /proc on Linux, `ps` fallback)
  * list network connections (via /proc/net/tcp+udp, `ss`/`netstat` fallback)
  * flag suspicious behaviour with a small built-in rule set
    (severity High / Medium / Low, plain-English explanation each)
  * `scan`  -- one-shot snapshot + report
  * `watch` -- repeat the scan N times and show what appeared / vanished
  * `report` -- re-render a saved JSON report as text, or run a fresh scan

DISCLAIMER -- AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only monitor systems
you own or have explicit written permission to test -- monitoring
anything else may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python3 runseeker.py scan [--format json|text] [--output FILE]
                              [--proc-root /proc] [--max-connections N]
    python3 runseeker.py watch [--times N] [--interval SECONDS]
                               [--format json|text] [--output FILE]
    python3 runseeker.py report [--input FILE] [--format json|text]
    python3 runseeker.py --version
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER -- AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only monitor systems "
    "you own or have explicit written permission to test -- monitoring "
    "anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

BANNER = "RunSeeker v%s -- userspace runtime monitor\n%s\n" % (VERSION, DISCLAIMER)

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# Ports that are normal for a server / desktop to listen on or talk to.
# Anything else is not automatically bad -- it is just worth a look.
COMMON_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 139, 143,
    161, 162, 389, 443, 445, 465, 514, 587, 636, 993, 995, 1080, 1194,
    1433, 1521, 1723, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4369,
    5000, 5432, 5672, 5900, 5985, 5986, 6379, 6443, 8000, 8008, 8080,
    8081, 8443, 9000, 9090, 9200, 9300, 11211, 27017,
}

# Well-known server ports: listening on all interfaces on one of these
# is expected behaviour for a server, so RS-009 skips them.
SERVER_PORTS = {22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306,
                5432, 6379, 8080, 8443}

# Executable locations that are normal for a system service.
SYSTEM_EXE_PREFIXES = ("/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/",
                       "/usr/lib/", "/usr/local/sbin/", "/usr/local/bin/")

# Places a legitimate program almost never runs from. Malware loves
# them because any user can write there without root.
SUSPICIOUS_EXE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/",
                           "/dev/mqueue/", "/run/user/")

# System binary names. A process using one of these names while its
# executable lives somewhere else is probably pretending to be legit.
SYSTEM_NAMES = {"sshd", "systemd", "init", "cron", "crond", "dbus-daemon",
                "nginx", "apache2", "mysqld", "postgres", "dockerd",
                "containerd", "kubelet", "ssmtp", "exim4", "postfix"}

# Substrings (lower-cased) in a process name / command line that are
# strongly associated with malicious tooling.
SUSPICIOUS_TOKENS = ("xmrig", "minerd", "monero", "cryptonight",
                     "keylog", "mimikatz", "meterpreter", "cobaltstrike",
                     "ransomware", "rootkit", "backdoor", "stratum+tcp",
                     "stratum://", "pool.minexmr", "xmrig")

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN", "0B": "CLOSING",
}

DEFAULT_MAX_CONNECTIONS = 20
DEFAULT_SHORT_LIVED_SECONDS = 60
DEFAULT_EXTERNAL_IP_THRESHOLD = 5


# ---------------------------------------------------------------- helpers

def is_private_ip(ip):
    """True for RFC1918 / loopback / link-local addresses, False otherwise.

    Returns False (treated as external) for anything unparseable, so a
    weird address is flagged rather than silently trusted.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


def _parse_hex_ip(hex_ip):
    """Decode a /proc/net/tcp style hex IP (little-endian per 4-byte group).

    IPv4: 8 hex chars -> dotted quad. IPv6: 32 hex chars -> colon form.
    Returns the string form, or the raw value if it cannot be decoded.
    """
    try:
        raw = bytes.fromhex(hex_ip)
    except ValueError:
        return hex_ip
    if len(raw) == 4:
        return socket.inet_ntoa(raw[::-1])
    if len(raw) == 16:
        grouped = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        try:
            return socket.inet_ntop(socket.AF_INET6, grouped)
        except (OSError, ValueError):
            return hex_ip
    return hex_ip


def _parse_hex_addr(addr):
    """Parse a /proc/net 'IP:PORT' hex address into (ip, port)."""
    if ":" not in addr:
        return addr, 0
    hex_ip, hex_port = addr.rsplit(":", 1)
    try:
        port = int(hex_port, 16)
    except ValueError:
        port = 0
    return _parse_hex_ip(hex_ip), port


def parse_proc_net_line(line, proto):
    """Parse one /proc/net/tcp (or udp) data line into a connection dict.

    Returns None for header lines, blank lines and malformed lines --
    a bad line must never crash a scan.
    """
    parts = line.split()
    if len(parts) < 10:
        return None
    if parts[0].rstrip(":").isalpha() and parts[0].rstrip(":") == "sl":
        return None
    try:
        int(parts[0].rstrip(":"))
    except ValueError:
        return None
    local_ip, local_port = _parse_hex_addr(parts[1])
    remote_ip, remote_port = _parse_hex_addr(parts[2])
    state = TCP_STATES.get(parts[3].upper(), parts[3])
    try:
        inode = int(parts[9])
    except (ValueError, IndexError):
        inode = 0
    try:
        uid = int(parts[7])
    except (ValueError, IndexError):
        uid = None
    return {
        "proto": proto,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "state": state,
        "inode": inode,
        "uid": uid,
        "pid": None,
    }


def make_process(pid, name="", exe="", cmdline="", ppid=1, state="R",
                 age_seconds=None, uid=None):
    """Build a process record (the shape collectors return). Tests and
    fixtures use this so synthetic data always matches the real shape."""
    return {
        "pid": int(pid),
        "ppid": int(ppid),
        "name": name,
        "exe": exe,
        "cmdline": cmdline,
        "state": state,
        "age_seconds": age_seconds,
        "uid": uid,
        "is_kernel_thread": False,
    }


def make_connection(proto="tcp", local_ip="127.0.0.1", local_port=0,
                    remote_ip="0.0.0.0", remote_port=0, state="ESTABLISHED",
                    pid=None, inode=0):
    """Build a connection record (the shape collectors return)."""
    return {
        "proto": proto,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "state": state,
        "inode": inode,
        "uid": None,
        "pid": pid,
    }


# ---------------------------------------------------------------- /proc collectors

def _read_file(path):
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except (OSError, UnicodeError):
        return None


def _boot_time(proc_root):
    """Seconds since the epoch when the machine booted, or None."""
    text = _read_file(os.path.join(proc_root, "stat"))
    if not text:
        return None
    for line in text.splitlines():
        if line.startswith("btime "):
            try:
                return int(line.split()[1])
            except (ValueError, IndexError):
                return None
    return None


def _clock_ticks_per_second():
    try:
        return os.sysconf("SC_CLK_TCK")
    except (AttributeError, ValueError, OSError):
        return 100


def _parse_stat(text, pid):
    """Parse /proc/<pid>/stat into (name, state, ppid, start_ticks).

    Returns None when the line is malformed. The comm field is in
    parentheses and may itself contain spaces or parentheses, so it is
    found by the first '(' and the last ')'.
    """
    try:
        open_paren = text.index("(")
        close_paren = text.rindex(")")
        name = text[open_paren + 1:close_paren]
        rest = text[close_paren + 2:].split()
        state = rest[0]
        ppid = int(rest[1])
        start_ticks = int(rest[19])
        return name, state, ppid, start_ticks
    except (ValueError, IndexError):
        return None


def collect_processes(proc_root="/proc"):
    """Snapshot running processes.

    Linux: reads /proc/<pid>/{stat,status,cmdline} and the `exe`
    symlink. Anywhere else (or when /proc is missing): falls back to
    `ps -eo pid,ppid,comm,args`. Never raises -- on failure it returns
    whatever it managed to collect, which may be an empty list.
    """
    if os.path.isdir(proc_root):
        return _collect_processes_proc(proc_root)
    return _collect_processes_ps()


def _collect_processes_proc(proc_root):
    processes = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return _collect_processes_ps()
    btime = _boot_time(proc_root)
    ticks = _clock_ticks_per_second()
    now = time.time()
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        pid_dir = os.path.join(proc_root, entry)
        stat_text = _read_file(os.path.join(pid_dir, "stat"))
        if not stat_text:
            continue
        parsed = _parse_stat(stat_text, pid)
        if parsed is None:
            continue
        name, state, ppid, start_ticks = parsed
        # Executable path; a deleted binary shows as "... (deleted)".
        try:
            exe = os.readlink(os.path.join(pid_dir, "exe"))
        except OSError:
            exe = ""
        cmdline_raw = _read_file(os.path.join(pid_dir, "cmdline"))
        cmdline = ""
        if cmdline_raw:
            cmdline = cmdline_raw.replace("\x00", " ").strip()
        uid = None
        status_text = _read_file(os.path.join(pid_dir, "status"))
        if status_text:
            for line in status_text.splitlines():
                if line.startswith("Uid:"):
                    try:
                        uid = int(line.split()[1])
                    except (ValueError, IndexError):
                        uid = None
                    break
        age_seconds = None
        if btime is not None:
            age_seconds = max(0, int(now - (btime + start_ticks / ticks)))
        proc = make_process(pid, name=name, exe=exe, cmdline=cmdline,
                            ppid=ppid, state=state, age_seconds=age_seconds,
                            uid=uid)
        # Kernel threads: children of kthreadd (pid 2), no exe, no cmdline.
        proc["is_kernel_thread"] = (pid == 2 or ppid == 2)
        processes.append(proc)
    processes.sort(key=lambda p: p["pid"])
    return processes


def _collect_processes_ps():
    """Fallback collector using `ps`. Used when /proc is unavailable."""
    try:
        out = subprocess.run(
            ["ps", "-eo", "pid,ppid,comm,args"],
            capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return []
    if out.returncode != 0:
        return []
    processes = []
    for line in out.stdout.splitlines()[1:]:
        parts = line.split(None, 3)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        name = parts[2]
        cmdline = parts[3] if len(parts) > 3 else ""
        processes.append(make_process(pid, name=name, cmdline=cmdline,
                                      ppid=ppid))
    processes.sort(key=lambda p: p["pid"])
    return processes


def _inode_to_pid_map(proc_root):
    """Map socket inode -> pid by scanning /proc/<pid>/fd symlinks."""
    mapping = {}
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return mapping
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            m = re.match(r"socket:\[(\d+)\]", target)
            if m:
                mapping.setdefault(int(m.group(1)), int(entry))
    return mapping


def collect_connections(proc_root="/proc"):
    """List network connections.

    Linux: parses /proc/net/{tcp,tcp6,udp,udp6} and attributes each
    socket to a pid via /proc/<pid>/fd. Elsewhere: `ss` then `netstat`
    fallback. Never raises -- returns [] when nothing works.
    """
    net_dir = os.path.join(proc_root, "net")
    if os.path.isdir(net_dir):
        return _collect_connections_proc(proc_root, net_dir)
    return _collect_connections_fallback()


def _collect_connections_proc(proc_root, net_dir):
    inode_map = _inode_to_pid_map(proc_root)
    connections = []
    for filename, proto in (("tcp", "tcp"), ("tcp6", "tcp6"),
                            ("udp", "udp"), ("udp6", "udp6")):
        text = _read_file(os.path.join(net_dir, filename))
        if not text:
            continue
        for line in text.splitlines():
            conn = parse_proc_net_line(line, proto)
            if conn is None:
                continue
            if conn["inode"]:
                conn["pid"] = inode_map.get(conn["inode"])
            connections.append(conn)
    return connections


def _collect_connections_fallback():
    """Fallback via `ss -tunap`, then `netstat -tunap`."""
    for cmd in (["ss", "-tunap"], ["netstat", "-tunap"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        if out.returncode != 0 or not out.stdout.strip():
            continue
        parsed = _parse_ss_output(out.stdout)
        if parsed:
            return parsed
    return []


_SS_LINE = re.compile(
    r"^(tcp|udp)\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)"
    r"(?:\s+users:\(\(\"([^\"]+)\"[^)]*?pid=(\d+))?")


def _parse_ss_output(text):
    """Parse `ss -tunap` / `netstat -tunap` output, best effort."""
    connections = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("Netid", "Proto", "Active")):
            continue
        m = _SS_LINE.match(line)
        if not m:
            continue
        proto = m.group(1)
        local = m.group(2)
        remote = m.group(3)
        state = m.group(4)
        name = m.group(5) or ""
        pid = int(m.group(6)) if m.group(6) else None
        local_ip, local_port = _split_host_port(local)
        remote_ip, remote_port = _split_host_port(remote)
        if local_ip is None:
            continue
        connections.append(make_connection(
            proto=proto, local_ip=local_ip, local_port=local_port,
            remote_ip=remote_ip, remote_port=remote_port,
            state=state, pid=pid))
    return connections


def _split_host_port(addr):
    """Split 'ip:port' (or '[ipv6]:port') into (ip, port)."""
    if addr.startswith("["):
        try:
            ip, rest = addr[1:].split("]", 1)
            return ip, int(rest.lstrip(":"))
        except ValueError:
            return None, 0
    if ":" not in addr:
        return addr, 0
    ip, port = addr.rsplit(":", 1)
    try:
        return ip, int(port)
    except ValueError:
        return ip, 0


# ---------------------------------------------------------------- rule engine

def _finding(rule_id, title, severity, pid, name, evidence, explanation,
             recommendation):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "pid": pid,
        "process": name,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
    }


def _is_suspicious_path(exe):
    if not exe:
        return False
    if exe.startswith(SUSPICIOUS_EXE_PREFIXES):
        return True
    basename = exe.rsplit("/", 1)[-1]
    return basename.startswith(".") and basename not in (".", "..")


def _is_system_path(exe):
    return bool(exe) and exe.startswith(SYSTEM_EXE_PREFIXES)


def analyze(processes, connections, max_connections=DEFAULT_MAX_CONNECTIONS,
            short_lived_seconds=DEFAULT_SHORT_LIVED_SECONDS,
            external_ip_threshold=DEFAULT_EXTERNAL_IP_THRESHOLD):
    """Run the rule set over a snapshot. Returns a list of findings,
    sorted High -> Medium -> Low, then by rule id.

    `processes` and `connections` are the dicts the collectors return,
    so the engine can be tested with synthetic data without touching
    the live machine.
    """
    findings = []
    by_pid = {p["pid"]: p for p in processes}

    conns_by_pid = {}
    for conn in connections:
        if conn.get("pid") is not None:
            conns_by_pid.setdefault(conn["pid"], []).append(conn)

    for proc in processes:
        pid = proc["pid"]
        name = proc.get("name") or ""
        exe = proc.get("exe") or ""
        cmdline = proc.get("cmdline") or ""
        conns = conns_by_pid.get(pid, [])
        external_conns = [c for c in conns
                          if not is_private_ip(c.get("remote_ip") or "")]
        listeners = [c for c in conns if c.get("state") == "LISTEN"]

        if proc.get("is_kernel_thread"):
            continue

        # RS-001 -- High: process running from a deleted executable.
        if exe.endswith(" (deleted)"):
            findings.append(_finding(
                "RS-001", "Process running from a deleted executable",
                "High", pid, name,
                "exe=%s" % exe,
                "The binary this process started from has been deleted "
                "from disk, but the process is still running. Attackers "
                "delete their binary after launching it so nothing is "
                "left on disk to examine; a deleted binary can also be a "
                "sign that an update replaced the file while the old "
                "process kept running.",
                "Check what the process is doing (its open files and "
                "connections), then restart it from the current binary "
                "or kill it if you do not recognise it."))

        # RS-002 -- High: process executing from a world-writable temp dir.
        if _is_suspicious_path(exe):
            exe_dir = exe.rsplit("/", 1)[0] + "/"
            findings.append(_finding(
                "RS-002", "Process executing from a temporary directory",
                "High", pid, name,
                "exe=%s" % exe,
                "This process runs from %s, a directory any user can "
                "write to. Legitimate software is installed in system "
                "directories; malware and cryptominers commonly launch "
                "from /tmp or /dev/shm so they leave no installed trace."
                % exe_dir,
                "Find out who started it and why. If you did not start "
                "it yourself, kill it and remove the file."))

        # RS-003 -- High: short-lived process talking to the internet.
        age = proc.get("age_seconds")
        if (age is not None and age < short_lived_seconds
                and external_conns):
            conn = external_conns[0]
            findings.append(_finding(
                "RS-003", "Short-lived process connecting to an external IP",
                "High", pid, name,
                "age=%ds, remote=%s:%d"
                % (age, conn.get("remote_ip"), conn.get("remote_port")),
                "This process started less than %d seconds ago and is "
                "already talking to an address outside your network. "
                "Short-lived processes that phone home immediately are a "
                "classic sign of a downloader, a reverse shell, or "
                "data being sent out." % short_lived_seconds,
                "Inspect the process command line and its destination. "
                "If it is not a program you trust, kill it and block "
                "the destination."))

        # RS-004 -- Medium: listening on an unusual port.
        for conn in listeners:
            port = conn.get("local_port") or 0
            if port and port not in COMMON_PORTS:
                findings.append(_finding(
                    "RS-004", "Process listening on an unusual port",
                    "Medium", pid, name,
                    "listening on %s:%d (%s)"
                    % (conn.get("local_ip"), port, conn.get("proto")),
                    "Port %d is not a port that common services use. "
                    "An unexpected listener can be a backdoor, a test "
                    "server someone forgot, or a legitimate app on a "
                    "custom port -- either way it is open for anyone "
                    "who can reach this machine." % port,
                    "Check whether you expect this service. If not, "
                    "stop it; if yes, make sure it needs no login it "
                    "does not have."))

        # RS-005 -- Medium: one process holds very many connections.
        if len(conns) >= max_connections:
            findings.append(_finding(
                "RS-005", "Process holds an unusually high number of connections",
                "Medium", pid, name,
                "%d connections (threshold %d)"
                % (len(conns), max_connections),
                "One process holding %d simultaneous connections is "
                "unusual for a normal desktop program. It can be a "
                "browser or a sync tool -- or a scanner, a flood tool, "
                "or a process talking to many victims at once."
                % len(conns),
                "Look at where the connections go. A spread of many "
                "different destinations from one process deserves a "
                "closer look."))

        # RS-006 -- Medium: connections to many different external IPs.
        distinct_external = {c.get("remote_ip") for c in external_conns}
        if len(distinct_external) >= external_ip_threshold:
            findings.append(_finding(
                "RS-006", "Process talks to many different external hosts",
                "Medium", pid, name,
                "%d distinct external IPs" % len(distinct_external),
                "This process has open connections to %d different "
                "addresses outside your network. Normal programs talk "
                "to a handful of servers; talking to many unrelated "
                "hosts looks like scanning, peer-to-peer traffic, or "
                "a compromised host reaching out."
                % len(distinct_external),
                "List the destinations and check whether they belong "
                "to services you actually use."))

        # RS-007 -- Low: no executable path could be found.
        if not exe and not cmdline:
            findings.append(_finding(
                "RS-007", "Process has no visible executable or command line",
                "Low", pid, name,
                "pid=%d, exe and cmdline are both empty" % pid,
                "RunSeeker could not see what this process is or where "
                "it came from. That is often just a permission limit "
                "(you can only fully inspect your own processes), but "
                "a process that hides its own binary is also a hiding "
                "technique.",
                "Re-run as the same user (or root, on a system you "
                "own) to see the full details."))

        # RS-008 -- Medium: external connection on an unusual remote port.
        for conn in external_conns:
            port = conn.get("remote_port") or 0
            if port and port not in COMMON_PORTS and port < 10000:
                findings.append(_finding(
                    "RS-008", "Connection to an external host on an unusual port",
                    "Medium", pid, name,
                    "remote=%s:%d (%s)"
                    % (conn.get("remote_ip"), port, conn.get("proto")),
                    "This process is talking to an outside host on port "
                    "%d, which is not a port normal services use. "
                    "Unusual outbound ports are used by reverse shells "
                    "and command-and-control channels because firewalls "
                    "often only watch the well-known ports." % port,
                    "Check the destination. If it is not a service you "
                    "recognise, kill the process and investigate."))

        # RS-009 -- Low: listening on all interfaces.
        for conn in listeners:
            if conn.get("local_ip") in ("0.0.0.0", "::"):
                port = conn.get("local_port") or 0
                if port and port not in SERVER_PORTS:
                    findings.append(_finding(
                        "RS-009", "Service listening on all network interfaces",
                        "Low", pid, name,
                        "listening on %s:%d (%s)"
                        % (conn.get("local_ip"), port, conn.get("proto")),
                        "This service accepts connections from any "
                        "network this machine is on, not just from this "
                        "machine itself. That is fine for a real server "
                        "but risky for a development or test service.",
                        "If only this machine needs it, bind it to "
                        "127.0.0.1 instead."))

        # RS-010 -- High: name of a system service, wrong location.
        if (name in SYSTEM_NAMES and exe and not _is_system_path(exe)
                and not exe.endswith(" (deleted)")):
            findings.append(_finding(
                "RS-010", "Process impersonating a system service",
                "High", pid, name,
                "name=%s, exe=%s" % (name, exe),
                "This process calls itself '%s', the name of a system "
                "service, but its program lives at %s instead of in a "
                "system directory. Malware copies trusted names to "
                "blend in with a process listing." % (name, exe),
                "Do not trust the name. Check the full path and "
                "command line, and kill it if it is not the real "
                "service."))

        # RS-011 -- Medium: suspicious keyword in name or command line.
        haystack = ("%s %s" % (name, cmdline)).lower()
        for token in SUSPICIOUS_TOKENS:
            if token in haystack:
                findings.append(_finding(
                    "RS-011", "Process name or command line matches a known malicious tool",
                    "Medium", pid, name,
                    "matched token '%s' in '%s'"
                    % (token, (name + " " + cmdline).strip()[:120]),
                    "The process name or command line contains '%s', "
                    "a word strongly associated with malicious "
                    "tooling (miners, credential stealers, remote "
                    "access tools). It may be a false alarm -- for "
                    "example a security lab or a file with that word "
                    "in its path -- but it is worth checking."
                    % token,
                    "Confirm what the program is. If it is a miner or "
                    "remote-access tool you did not install, remove it."))
                break

        # RS-012 -- Low: orphan process running from a user-writable place.
        if (proc.get("ppid") == 1 and exe
                and (exe.startswith("/home/") or _is_suspicious_path(exe))):
            findings.append(_finding(
                "RS-012", "Orphan process running from a user directory",
                "Low", pid, name,
                "ppid=1, exe=%s" % exe,
                "This process has no parent (its parent is init) but "
                "its program lives in a user-writable directory. "
                "Detached processes started from a home or temp "
                "directory are a common persistence trick: they "
                "survive the terminal or session that launched them.",
                "Check how it was started (autostart entries, cron, "
                "systemd user units) and remove it if it should not "
                "be there."))

    # Findings for connections with no matching process at all: the
    # process may have exited already, or belong to another user.
    known_pids = set(by_pid)
    for conn in connections:
        if conn.get("pid") is None and conn.get("state") == "ESTABLISHED":
            if not is_private_ip(conn.get("remote_ip") or ""):
                findings.append(_finding(
                    "RS-008", "Connection to an external host on an unusual port",
                    "Low", None, "(unknown process)",
                    "remote=%s:%d (%s), no owning process found"
                    % (conn.get("remote_ip"), conn.get("remote_port"),
                       conn.get("proto")),
                    "An established connection to an outside host could "
                    "not be matched to any visible process. The process "
                    "may have just exited, or it may belong to another "
                    "user you cannot inspect.",
                    "Re-run with more privileges on a system you own, "
                    "and watch whether the connection comes back."))
                break

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                 f["rule_id"], f["pid"] or 0))
    return findings


# ---------------------------------------------------------------- reports

def summarize(findings):
    """Count findings per severity."""
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    counts["total"] = len(findings)
    return counts


def run_scan(proc_root="/proc", max_connections=DEFAULT_MAX_CONNECTIONS):
    """Take one snapshot and analyse it. Returns a report dict."""
    processes = collect_processes(proc_root)
    connections = collect_connections(proc_root)
    findings = analyze(processes, connections,
                       max_connections=max_connections)
    return {
        "tool": "RunSeeker",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "hostname": socket.gethostname(),
        "summary": {
            "processes": len(processes),
            "connections": len(connections),
            "findings": summarize(findings),
        },
        "findings": findings,
        "processes": processes,
        "connections": connections,
    }


def run_watch(times=3, interval=5, proc_root="/proc",
              max_connections=DEFAULT_MAX_CONNECTIONS, sleep=time.sleep):
    """Repeat the scan `times` times. Tracks which processes appeared
    or disappeared between rounds -- a process that appears in one
    round and is gone in the next was short-lived, which is itself
    worth knowing about."""
    rounds = []
    previous_pids = None
    for round_no in range(1, times + 1):
        report = run_scan(proc_root=proc_root,
                          max_connections=max_connections)
        current_pids = {p["pid"] for p in report["processes"]}
        if previous_pids is None:
            new_pids = []
            gone_pids = []
        else:
            new_pids = sorted(current_pids - previous_pids)
            gone_pids = sorted(previous_pids - current_pids)
        by_pid = {p["pid"]: p for p in report["processes"]}
        report["round"] = round_no
        report["new_processes"] = [
            {"pid": pid, "name": by_pid[pid].get("name"),
             "exe": by_pid[pid].get("exe")} for pid in new_pids
            if pid in by_pid]
        report["gone_pids"] = gone_pids
        rounds.append(report)
        previous_pids = current_pids
        if round_no < times:
            sleep(interval)
    all_findings = [f for r in rounds for f in r["findings"]]
    return {
        "tool": "RunSeeker",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "hostname": socket.gethostname(),
        "mode": "watch",
        "times": times,
        "interval_seconds": interval,
        "summary": {
            "rounds": times,
            "findings": summarize(all_findings),
            "new_processes_total": sum(len(r["new_processes"])
                                       for r in rounds),
            "gone_pids_total": sum(len(r["gone_pids"]) for r in rounds),
        },
        "rounds": rounds,
    }


def format_text(report):
    """Render a scan report as human-readable text."""
    lines = [BANNER.rstrip()]
    if report.get("mode") == "watch":
        lines.append("Watch: %d rounds, %ds apart"
                     % (report.get("times"), report.get("interval_seconds")))
        lines.append("New processes seen: %d   Processes that vanished: %d"
                     % (report["summary"]["new_processes_total"],
                        report["summary"]["gone_pids_total"]))
        lines.append("")
        for rnd in report["rounds"]:
            lines.append("--- round %d ---" % rnd["round"])
            lines.extend(_format_scan_lines(rnd))
        return "\n".join(lines) + "\n"
    return "\n".join(_format_scan_lines(report)) + "\n"


def _format_scan_lines(report):
    summary = report["summary"]
    counts = summary["findings"]
    lines = [
        "Host: %s   Scanned at: %s (UTC)"
        % (report.get("hostname"), report.get("generated_at")),
        "Processes: %d   Connections: %d   Findings: %d "
        "(High %d, Medium %d, Low %d)"
        % (summary["processes"], summary["connections"], counts["total"],
           counts["High"], counts["Medium"], counts["Low"]),
        "",
    ]
    findings = report["findings"]
    if not findings:
        lines.append("No suspicious behaviour found. "
                     "That does not prove the machine is clean -- it "
                     "means nothing in this snapshot matched the rules.")
        return lines
    for f in findings:
        lines.append("[%s] %s -- %s (pid %s)"
                     % (f["severity"], f["rule_id"], f["title"],
                        f["pid"] if f["pid"] is not None else "?"))
        lines.append("  Process : %s" % f["process"])
        lines.append("  Evidence: %s" % f["evidence"])
        lines.append("  Why it matters: %s" % f["explanation"])
        lines.append("  What to do: %s" % f["recommendation"])
        lines.append("")
    return lines


def format_report(report, fmt):
    """Render a report dict as text or JSON (stdout-safe: no banner)."""
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=False)
    return format_text(report)


def render_saved_report(report, fmt):
    """Re-render a report previously saved with --output / --format json.

    Watch reports are supported too (their rounds are rendered in turn).
    """
    if fmt == "json":
        return json.dumps(report, indent=2)
    if report.get("mode") == "watch":
        return format_text(report)
    return "\n".join(_format_scan_lines(report)) + "\n"


# ---------------------------------------------------------------- CLI

def build_parser():
    parser = argparse.ArgumentParser(
        prog="runseeker",
        description="RunSeeker v%s -- userspace runtime monitor. "
                    "Snapshots processes and network connections and flags "
                    "suspicious behaviour. %s" % (VERSION, DISCLAIMER))
    parser.add_argument("--version", action="version",
                        version="RunSeeker %s" % VERSION)
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="one-shot snapshot + report")
    p_scan.add_argument("--format", choices=["text", "json"],
                        default="text", help="report format (default: text)")
    p_scan.add_argument("--output", help="write the report to this file")
    p_scan.add_argument("--proc-root", default="/proc",
                        help="root of the proc filesystem (default: /proc)")
    p_scan.add_argument("--max-connections", type=int,
                        default=DEFAULT_MAX_CONNECTIONS,
                        help="connections per process that trigger RS-005 "
                             "(default: %d)" % DEFAULT_MAX_CONNECTIONS)

    p_watch = sub.add_parser("watch", help="repeat the scan N times")
    p_watch.add_argument("--times", type=int, default=3,
                         help="number of scans (default: 3)")
    p_watch.add_argument("--interval", type=float, default=5,
                         help="seconds between scans (default: 5)")
    p_watch.add_argument("--format", choices=["text", "json"],
                         default="text", help="report format (default: text)")
    p_watch.add_argument("--output", help="write the report to this file")
    p_watch.add_argument("--proc-root", default="/proc",
                         help="root of the proc filesystem (default: /proc)")
    p_watch.add_argument("--max-connections", type=int,
                         default=DEFAULT_MAX_CONNECTIONS,
                         help="connections per process that trigger RS-005")

    p_report = sub.add_parser(
        "report", help="re-render a saved JSON report, or run a fresh scan")
    p_report.add_argument("--input", help="JSON report file to re-render")
    p_report.add_argument("--format", choices=["text", "json"],
                          default="text", help="report format (default: text)")
    p_report.add_argument("--proc-root", default="/proc",
                          help="root of the proc filesystem (default: /proc)")
    return parser


def _emit(report, fmt, output_path):
    """Print the report (stdout) and optionally save it to a file."""
    text = format_report(report, fmt)
    if output_path:
        try:
            with open(output_path, "w") as fh:
                fh.write(text if text.endswith("\n") else text + "\n")
        except OSError as exc:
            print("runseeker: cannot write %s: %s" % (output_path, exc),
                  file=sys.stderr)
            return 1
    print(text)
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    if args.command == "scan":
        if args.max_connections < 1:
            parser.error("--max-connections must be at least 1")
        report = run_scan(proc_root=args.proc_root,
                          max_connections=args.max_connections)
        if args.format == "text":
            print(BANNER, file=sys.stderr)
        _emit(report, args.format, args.output)
        return 2 if report["summary"]["findings"]["High"] else 0

    if args.command == "watch":
        if args.times < 1:
            parser.error("--times must be at least 1")
        if args.interval < 0:
            parser.error("--interval must not be negative")
        report = run_watch(times=args.times, interval=args.interval,
                           proc_root=args.proc_root,
                           max_connections=args.max_connections)
        if args.format == "text":
            print(BANNER, file=sys.stderr)
        _emit(report, args.format, args.output)
        return 2 if report["summary"]["findings"]["High"] else 0

    if args.command == "report":
        if args.input:
            try:
                with open(args.input) as fh:
                    saved = json.load(fh)
            except (OSError, ValueError) as exc:
                print("runseeker: cannot read %s: %s" % (args.input, exc),
                      file=sys.stderr)
                return 1
            print(render_saved_report(saved, args.format))
            return 0
        report = run_scan(proc_root=args.proc_root)
        if args.format == "text":
            print(BANNER, file=sys.stderr)
        _emit(report, args.format, args.output)
        return 2 if report["summary"]["findings"]["High"] else 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
