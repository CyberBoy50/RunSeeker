# RunSeeker

**Userspace runtime monitor — watch what your Linux machine is really doing, with no kernel module, no eBPF and no root.**

RunSeeker snapshots running processes and network connections and flags
suspicious behaviour with a small, explainable rule set: deleted
executables, programs running from `/tmp`, short-lived processes phoning
home, listeners on unusual ports, processes impersonating system services,
and more. Every finding comes with a plain-English explanation of why it
matters and what to do about it.

> DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
> authorized security testing only. You are using it on your own
> responsibility. The authors are not responsible for how you use it, or
> for anything that happens because of your use. Only monitor systems you
> own or have explicit written permission to test — monitoring anything
> else may be illegal (for example, PECA 2016 in Pakistan).

## What it does

| Command | What it does |
|---|---|
| `scan` | One-shot snapshot of processes + connections, analysed by the rule engine, printed as a report |
| `watch` | Repeat the scan N times (`--times`, `--interval`) and show which processes appeared or vanished between rounds |
| `report` | Re-render a saved JSON report as text (`--input FILE`), or run a fresh scan |
| `--format json\|text` | Machine-readable JSON (pure JSON on stdout) or human-readable text |
| `--max-connections N` | Connections per process that trigger RS-005 (default: 20) |

Exit codes: `0` = no High-severity findings, `2` = at least one High
finding, `1` = error (for example an unreadable `--input` file).

How it collects data (Linux first, graceful everywhere else):

- **Processes:** `/proc/<pid>/stat`, `status`, `cmdline` and the `exe`
  symlink (a deleted binary shows up as `... (deleted)`). Falls back to
  `ps -eo pid,ppid,comm,args` when `/proc` is missing.
- **Connections:** `/proc/net/tcp`, `tcp6`, `udp`, `udp6`, with each
  socket attributed to a process via `/proc/<pid>/fd`. Falls back to
  `ss -tunap`, then `netstat -tunap`.
- **Never crashes on missing data:** a malformed `/proc` line, a
  process that exits mid-scan, or a missing `/proc` just means less data,
  not an error.

## Install

```bash
# No dependencies. Python 3.8+ only, standard library only.
git clone <your-repo>/RunSeeker
cd RunSeeker
python3 runseeker.py --version
# RunSeeker 1.0.0
```

## Usage

```bash
# 1. One-shot scan (text report)
python3 runseeker.py scan

# 2. One-shot scan, JSON report (stdout is pure JSON)
python3 runseeker.py scan --format json

# 3. Save a JSON report to a file
python3 runseeker.py scan --format json --output report.json

# 4. Watch: scan 5 times, 10 seconds apart, and see what appears/vanishes
python3 runseeker.py watch --times 5 --interval 10

# 5. Re-render a saved JSON report as text
python3 runseeker.py report --input report.json

# 6. Lower the "too many connections" threshold to 10
python3 runseeker.py scan --max-connections 10
```

Example output — a clean scan (real run on this machine: 8 processes,
34 connections, no findings):

```
Host: htch-runtime   Scanned at: 2026-11-28T06:50:09Z (UTC)
Processes: 8   Connections: 34   Findings: 0 (High 0, Medium 0, Low 0)

No suspicious behaviour found. That does not prove the machine is clean -- it
means nothing in this snapshot matched the rules.
```

Example output — a scan that found something (from the sample data in
`fixtures/sample-processes.json`: 3 processes, 5 findings):

```
Host: kali-vm   Scanned at: 2026-11-28T06:50:00Z (UTC)
Processes: 3   Connections: 0   Findings: 5 (High 2, Medium 1, Low 2)

[High] RS-001 -- Process running from a deleted executable (pid 200)
  Process : evil
  Evidence: exe=/tmp/evil (deleted)
  Why it matters: The binary this process started from has been deleted from disk,
    but the process is still running. Attackers delete their binary after launching
    it so nothing is left on disk to examine; a deleted binary can also be a sign
    that an update replaced the file while the old process kept running.
  What to do: Check what the process is doing (its open files and connections),
    then restart it from the current binary or kill it if you do not recognise it.

[High] RS-002 -- Process executing from a temporary directory (pid 200)
  Process : evil
  Evidence: exe=/tmp/evil (deleted)
  Why it matters: This process runs from /tmp/, a directory any user can write to.
    Legitimate software is installed in system directories; malware and
    cryptominers commonly launch from /tmp or /dev/shm so they leave no
    installed trace.
  What to do: Find out who started it and why. If you did not start it yourself,
    kill it and remove the file.

[Medium] RS-011 -- Process name or command line matches a known malicious tool (pid 300)
  Process : xmrig
  Evidence: matched token 'xmrig' in 'xmrig xmrig --donate-level 1'
  Why it matters: The process name or command line contains 'xmrig', a word strongly
    associated with malicious tooling (miners, credential stealers, remote access
    tools). It may be a false alarm -- for example a security lab or a file with
    that word in its path -- but it is worth checking.
  What to do: Confirm what the program is. If it is a miner or remote-access tool
    you did not install, remove it.
```

## Rules

| Rule | Check | Severity |
|---|---|---|
| RS-001 | Process running from a deleted executable (`exe` ends ` (deleted)`) | High |
| RS-002 | Process executing from a temp dir (`/tmp`, `/dev/shm`, `/var/tmp`, …) | High |
| RS-003 | Short-lived process (under 60 s old) already talking to an external IP | High |
| RS-004 | Process listening on an unusual port (not in the common-ports list) | Medium |
| RS-005 | One process holds very many connections (default: 20+) | Medium |
| RS-006 | Process talks to many different external IPs (default: 5+) | Medium |
| RS-007 | Process has no visible executable or command line | Low |
| RS-008 | Connection to an external host on an unusual remote port | Medium |
| RS-009 | Service listening on all interfaces (`0.0.0.0` / `::`) on a non-server port | Low |
| RS-010 | Process impersonating a system service (name `sshd`/`systemd`/…, wrong location) | High |
| RS-011 | Process name / command line matches a known malicious tool (miner, keylogger, …) | Medium |
| RS-012 | Orphan process (parent is init) running from a user-writable directory | Low |

Kernel threads are skipped, and a connection that cannot be matched to
any visible process is reported once (RS-008, Low) instead of once per
socket. Private, loopback and link-local addresses are never treated as
"external".

## Tests

```bash
python3 -m unittest test_runseeker -v
```

**54 tests, all passing.** They cover: every rule firing (and not
firing) on synthetic process/connection data, `/proc/net/tcp` parsing
including the `fixtures/sample-tcp.txt` fixture, the fake-`/proc`
collectors (process fields, deleted executables, malformed lines,
inode-to-pid mapping), the watch-mode new/gone-process tracking, CLI
parsing and exit codes, JSON purity on stdout, and re-rendering a saved
report. No test depends on the live machine state.

## Upgrade over the original

RunSeeker is an original upgrade of the *idea* behind
[shirudo](https://github.com/shirudo-dev/shirudo) by the
[shirudo-dev](https://github.com/shirudo-dev) organisation — the
eBPF-based security platform for Linux from OpenAI and Cisco (built by
Cisco's Isovalent team), announced 23 November 2026. shirudo observes
process executions, network activity and privilege changes at kernel
level and ships signed micropatches ("upatches") that block vulnerable
paths at runtime, verified with TPM-signed evidence. It is licensed
under the **BSD-2-Clause License** (BPF programs dual-licensed
BSD/GPL) and had **2,414 stars** and 257 forks when checked on
28 November 2026. (Note: the short URL `github.com/shirudo` itself has
no public repositories — the project lives under the `shirudo-dev`
organisation.)

RunSeeker is **not a copy** of shirudo: all code here was written from
scratch, in Python instead of C/eBPF. It improves on shirudo in the
ways that matter for a student, a home lab, or a small team:

1. **No kernel, no TPM, no special hardware.** shirudo is pre-release
   and needs a Linux kernel with its signed-loader ABI and kernel
   patches, plus a TPM 2.0. RunSeeker runs on any ordinary Linux
   machine — including a Kali VM — as an unprivileged user, with
   nothing to install.
2. **Zero setup.** Pure Python 3.8+, standard library only. No build
   step, no Docker, no signing keys, no operator/target split.
3. **Plain-English findings.** Every finding explains *why it
   matters* and *what to do*, so a beginner can act on it without
   reading kernel documentation.
4. **Watch mode.** Repeated snapshots show what appeared and what
   vanished — the short-lived processes a one-shot scan would miss.
5. **Portable reports.** Text for humans, pure JSON for scripts and
   CI (exit code 2 when a High finding exists).
6. **Graceful everywhere.** On a machine without `/proc` it falls back
   to `ps` / `ss` / `netstat` and still reports what it can, instead
   of failing.

What shirudo does that RunSeeker does not: enforce anything. shirudo
*blocks* vulnerable paths in the kernel and proves it with TPM
evidence; RunSeeker only *observes and reports* from userspace. If
you need kernel-level enforcement and attestation on a production
fleet, use shirudo; if you need a quick, free way to see what is
running and talking on a machine you own, use RunSeeker.

## Remaining limits (honest)

RunSeeker is **not** zero-limits, and does not claim to be:

- **Observation only.** It cannot block, kill or contain anything.
  It reports; you decide and act.
- **Userspace blind spots.** A rootkit that hides processes or
  sockets from `/proc` will hide them from RunSeeker too. Kernel-level
  tools (like shirudo) see more.
- **Rules are heuristics, not proof.** An unusual port or a temp-dir
  binary can be perfectly legitimate; a finding means "look here",
  not "this is malware". There will be false positives.
- **Snapshot, not a stream.** Between scans, a process can start, do
  its work and exit unseen. `watch` narrows that window; it does not
  close it.
- **Needs permission to see everything.** Run as an unprivileged user
  you only fully inspect your own processes; other users' processes
  may show up with no executable path (RS-007) or no owning process.
- **Linux first.** Process and connection collection is built around
  `/proc`; on macOS/Windows it degrades to `ps`/`ss`/`netstat`
  output, which carries less detail (no executable path, no process
  age).

## License

BSD 2-Clause License — see [LICENSE](LICENSE). Same license as the
original shirudo project.

## Credit

Inspired by [shirudo](https://github.com/shirudo-dev/shirudo) by
[shirudo-dev](https://github.com/shirudo-dev) — the open-source
eBPF-based security platform for Linux from OpenAI and Cisco
(BSD-2-Clause). RunSeeker is an original, independent implementation:
no shirudo code was copied. If you need kernel-level runtime
protection with signed patches and TPM attestation, use shirudo; if
you need a free, no-setup userspace monitor, use RunSeeker.
