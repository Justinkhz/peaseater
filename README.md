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

peaseater runs each line of PEAS output through a few passes. The order matters: most of the value comes from throwing things away before anything gets matched.

**Encoding and OS detection** are automatic. It handles UTF-16 (common when WinPEAS is redirected on Windows), UTF-8, and BOM variants, and fingerprints the content to pick the Windows or Linux ruleset. Override with `--windows` or `--linux` if it ever guesses wrong.

**Noise filtering** is where most of the work happens. Port tables, hotfix lists, certificate dumps, snap duplicates, standard SUID binaries, and process capability sets all get stripped before matching, so the rules only ever see lines worth looking at.

**Pattern matching** ranks what survives against a prioritised rule set. Rules can carry their own exclusions, so `/usr/bin/pkexec` with a real CVE annotation gets flagged while `/usr/bin/mount` with a historical GTFOBins note does not.

**Token state awareness** (Windows) reads whether a privilege is actually enabled. An enabled SeImpersonatePrivilege is CRITICAL; a disabled one drops to HIGH so it doesn't inflate the ranking, but it still surfaces because groups like Backup Operators can re-enable it.

**The uncategorised-red bucket** is the safety net. On ANSI captures, anything PEAS painted red or yellow that survives noise filtering but matches no rule gets surfaced at MEDIUM. It stays out of your START HERE list but catches findings the ruleset doesn't yet know about.

**Content-based secret scanning** reads the actual values inside config files rather than just matching credential-looking filenames. It covers `database.json`, `.env`, and `wp-config.php` on Linux, and `web.config`, `appsettings.json`, and .NET connection strings on Windows (parsed field by field, so the SQL user and password come out together). It skips templated placeholders like `${DB_PASSWORD}`, groups the host/port/user/password from one file into a single finding, and raises anything whose username matches a local account to HIGH with a `su` or `runas` lead to test.

**Local service correlation** surfaces services bound to `127.0.0.1` that an external scan would never see, and links them to found credentials. A database credential plus a matching database on loopback is exactly what you want to test first. Service names are always guesses, flagged as such.

**Deduplication** collapses repetitive categories (writable registry keys, modifiable services, sockets, the same file across multiple sections) into one compact finding instead of forty near-identical lines.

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
- The content-based secret scanner (Linux and Windows) trades some precision for recall. It will occasionally surface example configs or test values, and it only scans inside sections where PEAS dumps file contents. The uncategorised-red bucket does not help here: PEAS does not colour-highlight config-file contents, so config-embedded secrets are caught by the content scanner alone.
- User correlation flags a credential whose username matches a local login user as a possible password-reuse lead. This is circumstantial, not confirmed. It is surfaced as HIGH to test, never auto-promoted to CRITICAL.
- Local service detection infers the service from the port number (e.g. 3306 is probably MySQL). This is always a guess, never confirmed, and is shown at INFO. Confirm the actual service manually.

---

## Related tools

- [nmap-triage](https://github.com/Justinkhz/nmap-triage) - parse and risk-rank Nmap XML output

---

## Disclaimer

This tool is intended for use on systems you own or have explicit written permission to test. Unauthorised access is illegal.

---

## License

MIT - see [LICENSE](LICENSE)
