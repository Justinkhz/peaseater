# peaseater

**Parse and triage WinPEAS and LinPEAS output into prioritised findings, with token privilege awareness and structured reports.**

A triage tool for PEAS output. Point it at a WinPEAS or LinPEAS file and it pulls out the findings that matter for privilege escalation and credential exposure, ranks them, and gives you a clean report in your terminal, as Markdown, or as JSON. It auto-detects Windows vs Linux and reads both ANSI-coloured and plaintext captures.

Zero dependencies. Pure Python stdlib. Runs on Kali out of the box.

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

---

## The problem

WinPEAS and LinPEAS routinely produce thousands of lines. The signal you actually need (token privileges, capabilities, kernel CVEs, credential exposures) is buried under TCP port tables, hotfix lists, certificate directories, and registry dumps. Reading all of it under time pressure is slow, and things get missed.

peaseater runs in seconds and gives you a ranked START HERE list so you work the highest-value findings first.

---

## Quick Start

```bash
python3 peaseater.py output.txt              # auto-detect Windows or Linux
python3 peaseater.py output.txt --windows    # force Windows (WinPEAS) mode
python3 peaseater.py output.txt --linux      # force Linux (LinPEAS) mode
python3 peaseater.py output.txt --md report.md --json report.json
python3 peaseater.py output.txt --quiet --md report.md   # file only, no stdout
```

Capture your PEAS output on the target, transfer it to your attacker box, then run peaseater against it.

```bash
# On the target (plaintext capture, always works)
./linpeas.sh > output.txt

# On the target (ANSI capture, preserves colour for better signal)
./linpeas.sh | tee output.txt

# Transfer and triage
python3 peaseater.py output.txt
```

---

## Usage

```
python3 peaseater.py [file] [options]
```

| Argument | Description |
|---|---|
| `file` | Path to WinPEAS or LinPEAS output file |
| `--windows` | Force Windows (WinPEAS) mode |
| `--linux` | Force Linux (LinPEAS) mode |
| `--json FILE` | Write findings as JSON |
| `--md FILE` | Write findings as Markdown |
| `--show-uncategorised` | Show the uncategorised red/yellow bucket in the report (hidden by default) |
| `--quiet` | Suppress terminal output (use with --json / --md) |

---

## What it surfaces

The tool recognises and prioritises the following categories of findings (not an exhaustive list):

### Windows (WinPEAS)

| Category | Severity |
|---|---|
| AutoLogon credentials | CRITICAL |
| Plaintext credentials in scripts/logs | CRITICAL |
| NTLM hash captured | CRITICAL |
| Backup Operators membership | CRITICAL |
| Dangerous group membership (DnsAdmins, Account Operators) | CRITICAL |
| Token privileges (with enabled/disabled state awareness) | CRITICAL / HIGH |
| AD object control (GenericAll) | CRITICAL |
| UAC disabled | CRITICAL |
| AlwaysInstallElevated | CRITICAL |
| Modifiable services | HIGH |
| Unquoted service paths | HIGH |
| DLL hijacking folders | HIGH |
| Writable HKLM registry keys | HIGH |
| No AV / AV exclusions | HIGH |
| LSA / Credential Guard disabled | HIGH |
| PowerShell history file | HIGH |
| Known critical CVEs (Zerologon, PrintNightmare) | HIGH |
| Secret in config file / connection string (user-correlated) | HIGH / MEDIUM |
| DPAPI master keys | MEDIUM |
| Leaked handles | MEDIUM |
| Interesting local services (loopback only) | INFO |

### Linux (LinPEAS)

| Category | Severity |
|---|---|
| Dangerous capabilities (cap_setuid, cap_dac_override) | CRITICAL |
| SUID binaries with known CVE annotations | CRITICAL |
| Kernel exploits (ranked matches) | CRITICAL |
| Known CVEs (PwnKit, Pack2TheRoot, DirtyCow) | CRITICAL |
| Sudo misconfigurations (NOPASSWD) | CRITICAL |
| SSH PermitRootLogin yes | CRITICAL |
| Writable web app / service files | HIGH |
| Writable cron / systemd files | HIGH |
| Root-run script / inotify watcher (writable-script privesc) | HIGH |
| Privileged group membership (lxd, docker, disk) | HIGH |
| Writable /etc/passwd or shadow | HIGH |
| High-risk Unix sockets | HIGH |
| Security protections disabled (SELinux, Seccomp) | HIGH |
| Secret in config file (literal value, user-correlated) | HIGH / MEDIUM |
| Interesting files (pcap, private keys, credential files) | MEDIUM |
| NFS no_root_squash | MEDIUM |
| Interesting local services (loopback only) | INFO |

---

## How it works

peaseater runs each line through a few passes. The order matters: most of the value comes from throwing things away before anything gets matched.

**Encoding and OS detection** are automatic. It handles UTF-16 (common when WinPEAS is redirected on Windows), UTF-8, and BOM variants, then fingerprints the content to pick the Windows or Linux ruleset. Override with `--windows` or `--linux` if it ever guesses wrong.

**Noise filtering** is where most of the work happens. Port tables, hotfix lists, certificate dumps, snap duplicates, standard SUID binaries, and process capability sets get stripped before matching, so the rules only ever see lines worth looking at.

**Pattern matching** ranks what survives against a prioritised rule set. Rules can carry their own exclusions, so `/usr/bin/pkexec` with a real CVE annotation gets flagged while `/usr/bin/mount` with a historical GTFOBins note does not.

**Token state awareness** (Windows) reads whether a privilege is actually enabled. An enabled SeImpersonatePrivilege is CRITICAL; a disabled one drops to HIGH so it doesn't inflate the ranking, but it still shows up, since groups like Backup Operators can re-enable it.

**The uncategorised-red bucket** is the safety net. On ANSI captures, anything PEAS painted red or yellow that survives noise filtering and looks security-relevant, but matches no rule, gets collected here. It's hidden by default (a one-line count points to it) since it's a "might contain something" net rather than a finding list. Show it inline with `--show-uncategorised`. It's always included in `--json` and `--md`.

**Content-based secret scanning** reads the actual values inside config files rather than just matching credential-looking filenames. It covers `database.json`, `.env`, and `wp-config.php` on Linux, and `web.config`, `appsettings.json`, and .NET connection strings on Windows (parsed field by field, so the SQL user and password come out together). It skips templated placeholders like `${DB_PASSWORD}`, groups the host, port, user, and password from one file into a single finding, and raises anything whose username matches a local account to HIGH with a `su` or `runas` lead to test.

**Local service correlation** surfaces services bound to `127.0.0.1` that an external scan would never see, and links them to found credentials. A database credential plus a matching database on loopback is exactly what you want to test first. Service names are always guesses, and flagged as such.

**Deduplication** collapses repetitive categories (writable registry keys, modifiable services, sockets, the same file across multiple sections) into one compact finding instead of forty near-identical lines.

---

## Output formats

**Terminal** (default) gives you ANSI colour-coded output: a ranked START HERE block, full findings grouped by category, and a short note on each.

**Markdown** (`--md`) is a clean report ready to paste into your notes or an engagement writeup.

**JSON** (`--json`) is structured output for automation, scripting, or a reporting pipeline.

```bash
# Useful jq queries
cat report.json | jq '.findings[] | select(.severity=="CRITICAL") | .finding'
cat report.json | jq '.findings[] | select(.category=="TOKEN PRIVILEGES") | {severity, finding}'
```

---

## Encoding and capture notes

peaseater handles both capture methods without any configuration:

| Method | Encoding | ANSI | Notes |
|---|---|---|---|
| `> output.txt` | UTF-16 (Windows) / UTF-8 (Linux) | No | Always works. Less signal. |
| `\| tee output.txt` | UTF-8 | Yes | Preferred. Keeps ANSI colours, which enables colour-aware analysis and the uncategorised-red bucket. |

On Windows, WinPEAS redirected with `>` commonly produces UTF-16 LE with a BOM. peaseater detects this automatically.

---

## Requirements

- Python 3.10+
- No third-party packages, stdlib only
- Windows, Linux and macOS supported

---

## Limitations

- It parses existing WinPEAS and LinPEAS output. It does not run PEAS itself.
- It uses rule-based matching and prioritisation, not exploit verification. Review findings before acting on them.
- The content-based secret scanner trades some precision for recall. It will occasionally surface example configs or test values, and it only scans inside sections where PEAS dumps file contents. The uncategorised-red bucket does not help here, because PEAS does not colour-highlight config-file contents, so config-embedded secrets rely on the content scanner alone.
- User correlation flags a credential whose username matches a local login user as a possible password-reuse lead. That's circumstantial, not confirmed, so it's surfaced at HIGH to test rather than promoted to CRITICAL.
- Local service detection guesses the service from the port number (3306 is probably MySQL, and so on). It's always a guess, shown at INFO, so confirm the service manually.
- With `linpeas.sh -a`, PEAS colours large PAM, GPG, Postfix and syslog dumps that aren't privesc findings. The uncategorised-red bucket skips those sections and only keeps colour-flagged lines that also contain a security-relevant keyword, so `-a` output stays readable. A genuinely novel red finding with no such keyword could in rare cases be filtered, so the raw file remains ground truth.

---

## Related tools

- [nmap-triage](https://github.com/Justinkhz/nmap-triage) - parse and risk-rank Nmap XML output

---

## Disclaimer

This tool is intended for use on systems you own or have explicit written permission to test. Unauthorised access is illegal.

---

## License

MIT - see [LICENSE](LICENSE)
