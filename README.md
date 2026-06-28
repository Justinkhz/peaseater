# peaseater

**Parse and triage WinPEAS and LinPEAS output into prioritised findings, with token privilege awareness and structured reports.**

A triage tool for PEAS output. Point it at a WinPEAS or LinPEAS output file and it extracts and prioritises findings commonly associated with privilege escalation and credential exposure, then produces a clean report in your terminal, as Markdown, or as JSON. It auto-detects Windows vs Linux and works with both ANSI and plaintext captures. Supports both plaintext and ANSI-coloured WinPEAS/LinPEAS output.

Zero dependencies. Pure Python stdlib. Runs on Kali out of the box.

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

---

## The problem

WinPEAS and LinPEAS routinely produce thousands of lines of output. The signal you actually need - token privileges, capabilities, kernel CVEs, credential exposures - is buried in noise: TCP port tables, hotfix lists, certificate directories, registry dumps. Reading it end-to-end under time pressure is slow and you will miss things.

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
# On the target (plaintext capture - always works)
./linpeas.sh > output.txt

# On the target (ANSI capture - preserves colour for better signal)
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
| DPAPI master keys | MEDIUM |
| Leaked handles | MEDIUM |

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
| Privileged group membership (lxd, docker, disk) | HIGH |
| Writable /etc/passwd or shadow | HIGH |
| High-risk Unix sockets | HIGH |
| Security protections disabled (SELinux, Seccomp) | HIGH |
| Interesting files (pcap, private keys, credential files) | MEDIUM |
| NFS no_root_squash | MEDIUM |

---

## How it works

**Encoding detection** handles UTF-16 LE/BE (common when WinPEAS output is redirected on Windows), UTF-8 with BOM, and standard UTF-8. You don't need to think about it.

**OS auto-detection** fingerprints the content against Windows and Linux signal patterns and picks the right ruleset automatically. You can override with `--windows` or `--linux` if needed.

**Noise filtering** strips out TCP port tables, hotfix lists, certificate directories, snap package duplicates, standard SUID binaries with historical-only GTFOBins annotations, and CapBnd/CapInh process capability sets before anything gets matched. This is most of the work.

**Pattern matching** runs every surviving line against a prioritised rule set. Rules support per-rule exclusion lists, so `/usr/bin/mount` with an Apple_Mac_OSX annotation gets filtered while `/usr/bin/pkexec` with a CVE annotation does not.

**Token state awareness** (Windows) parses token privileges for their enabled/disabled state. A disabled SeBackupPrivilege is ranked HIGH since it is not immediately usable, while an enabled SeImpersonatePrivilege is ranked CRITICAL. In a mixed category, CRITICAL findings surface first and are individually labelled so nothing gets buried.

**Uncategorised red bucket** catches the stuff the ruleset doesn't know about. On ANSI captures, any line painted red or yellow by PEAS that survives noise filtering but matches no rule gets surfaced at MEDIUM. It won't clutter your START HERE list but it will show up in the full output for you to review.

**Section-aware deduplication** collapses noisy categories like writable HKLM registry keys, modifiable services, and Unix sockets into a compact list per section rather than one finding per line.

**Path-based deduplication** collapses the same file path appearing across multiple LinPEAS sections (common with pcap files and SSH keys) into a single finding.

---

## Output formats

**Terminal** - ANSI colour-coded output with a ranked START HERE block, full findings grouped by category, and actionable notes on each category.

**Markdown** (`--md`) - a clean structured report ready to paste into your notes or an engagement report.

**JSON** (`--json`) - structured output suitable for automation, scripting, or integration into reporting pipelines.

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
| `\| tee output.txt` | UTF-8 | Yes | Preferred. Preserves ANSI colours, enabling colour-aware analysis and the uncategorised-red bucket. |

On Windows, WinPEAS redirected with `>` commonly produces UTF-16 LE with a BOM. peaseater detects this automatically.

---

## Requirements

- Python 3.10+
- No third-party packages - stdlib only
- Windows, Linux and macOS supported

---

## Limitations

- Parses existing WinPEAS and LinPEAS output; it does not execute PEAS itself.
- Uses rule-based matching and prioritisation rather than exploit verification.
- Findings should always be manually reviewed before exploitation or reporting.

---

## Disclaimer

This tool is intended for use on systems you own or have explicit written permission to test. Unauthorised access is illegal.

---

## License

MIT - see [LICENSE](LICENSE)
