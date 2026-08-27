#!/usr/bin/env python3
"""
peaseater.py - WinPEAS & LinPEAS Output Analyser
Extracts and prioritises high/critical findings from PEAS output files.
Run on your attacker box after transferring output from the target.

Usage:
  python3 peaseater.py output.txt              # auto-detect Windows/Linux
  python3 peaseater.py output.txt --windows    # force Windows mode
  python3 peaseater.py output.txt --linux      # force Linux mode
"""

import re
import sys
import os
import argparse
from collections import defaultdict

# ─────────────────────────────────────────────
# ANSI handling
# ─────────────────────────────────────────────
ANSI_ESCAPE = re.compile(r'\x1b\[[0-9;]*m')

def strip_ansi(text):
    return ANSI_ESCAPE.sub('', text)

def has_ansi(text):
    return bool(ANSI_ESCAPE.search(text))

def is_red_ansi(line):
    return bool(re.search(r'\x1b\[(?:1;31|31|91)m', line))

def is_red_yellow_ansi(line):
    return bool(re.search(r'\x1b\[(?:1;31|31|91|1;33|33|93)m', line))

# ─────────────────────────────────────────────
# Terminal colours
# ─────────────────────────────────────────────
class C:
    RED    = '\033[91m'
    YELLOW = '\033[93m'
    GREEN  = '\033[92m'
    CYAN   = '\033[96m'
    WHITE  = '\033[97m'
    BOLD   = '\033[1m'
    DIM    = '\033[2m'
    RESET  = '\033[0m'

# Category name for the uncategorised red/yellow safety-net bucket.
# Hidden from stdout by default (shown with --show-uncategorised); always
# included in --json / --md.
UNCATEGORISED_CAT = "UNCATEGORISED RED (PEAS flagged, no rule matched)"

# ─────────────────────────────────────────────
# OS AUTO-DETECTION
# ─────────────────────────────────────────────
def detect_os(raw):
    """
    Detect WinPEAS vs LinPEAS based on content fingerprints.

    Scans a large sample (not just the top) because LinPEAS -a pushes the
    first Linux-specific signals well past an 8KB window, behind a large
    banner and legend. Uses weighted, unambiguous markers and breaks ties
    toward Linux (plaintext WinPEAS markers are distinctive enough that a
    genuine Windows file always scores on them).
    """
    clean = strip_ansi(raw[:60000])

    # (pattern, weight) — high weight = unambiguous, can't appear on the other OS
    win_signals = [
        (r'\bWinPEAS\b', 5),
        (r'winpeass?\.exe', 5),
        (r'WINLPE-', 3),
        (r'T%P%P%P%', 4),            # plaintext WinPEAS section marker (specific)
        (r'SeBackupPrivilege', 4),
        (r'SeImpersonatePrivilege', 4),
        (r'ConsentPromptBehaviorAdmin', 4),
        (r'\bHKLM\\', 2),
        (r'C:\\Windows', 2),
        (r'PartOfDomain', 3),
    ]
    lin_signals = [
        (r'\bLinPEAS\b', 5),
        (r'linpeas\.sh', 5),
        (r'uid=\d+\(\w+\)\s+gid=', 5),
        (r'cap_setuid', 4),
        (r'PermitRootLogin', 3),
        (r'/etc/passwd', 2),
        (r'Linux version \d+\.\d+', 4),
        (r'╔══════════╣', 2),        # LinPEAS section banner
        (r'\bGTFOBins\b', 3),
        (r'/bin/bash\b', 2),
    ]
    win_score = sum(w for p, w in win_signals if re.search(p, clean, re.IGNORECASE))
    lin_score = sum(w for p, w in lin_signals if re.search(p, clean, re.IGNORECASE))
    # Tie or ambiguous → Linux (the safer default; Windows markers are
    # distinctive enough to win decisively when the file is really Windows).
    return 'windows' if win_score > lin_score else 'linux'



# ─────────────────────────────────────────────
# SECTION DETECTION (shared — same format)
# Handles:
#   ╔══════════╣ Section Name     (ANSI LinPEAS/WinPEAS)
#   T%P%P%c%   Section Name      (plaintext WinPEAS)
#   P%P%P%c%   Big Banner        (plaintext WinPEAS)
#   ════╣ Big Banner ╠════        (ANSI banners)
# ─────────────────────────────────────────────
def detect_section(line):
    clean = strip_ansi(line).strip()

    if not clean or re.match(r'^[\s═╔╚╠╣─%P T]+$', clean):
        return None

    # ANSI sub-section: ╔══════════╣ Name
    m = re.match(r'[╔╚══]+[╣╠]\s*(.+)', clean)
    if m:
        name = re.sub(r'\s*\(T[\d,]+\)\s*$', '', m.group(1)).strip()
        if len(name) > 3:
            return name

    # ANSI banner: ════╣ Big Name ╠════
    m = re.match(r'[═╔╚╠╣]{4,}\s*(.+?)\s*[╠╣═]{2,}', clean)
    if m:
        name = re.sub(r'\s*\(T[\d,]+(?:,T[\d,]+)*\)\s*$', '', m.group(1)).strip()
        if 3 < len(name) < 120:
            return name

    # Plaintext WinPEAS sub-section: T%P%P%...c% Name
    if clean.startswith('T%') and 'c%' in clean:
        parts = clean.split('c%', 1)
        if len(parts) == 2:
            name = re.sub(r'\s*\(T[\d,]+\)\s*$', '', parts[1]).strip()
            if len(name) > 3:
                return name

    # Plaintext WinPEAS banner: P%P%...c% Big Name `%P%
    m = re.match(r'^P%.*?c%\s+(.+?)\s+[`\'%]', clean)
    if m:
        name = re.sub(r'\s*\(T[\d,]+(?:,T[\d,]+)*\)\s*$', '', m.group(1)).strip()
        if len(name) > 3:
            return name

    return None

# ─────────────────────────────────────────────
# NOISE PATTERNS — WINDOWS
# ─────────────────────────────────────────────
WIN_NOISE = [
    r'^[╔╚╠╣═─\s=\-\*%]{6,}$',
    r'^\s*[Z%╚]\s',
    r'^\s*\[[\-\*]\]\s+(?:Check|Look|https?://)',
    r'^\s*(?:TCP|UDP)\s+[\d\.\:\[\]]+\s+\d+',
    r'^\s+[\d\.]+\s+[0-9A-F]{2}-[0-9A-F]{2}',
    r'\[#{3,}',
    r'^\s*[|\\/\-]{1,3}\s+(?:Do you like|Linux PE|Learn Cloud|Follow on|Respect on|Thank you)',
    r'^\s*[/\\]\-{10,}[/\\]',
    r'^\s*(?:HotFix ID|Installed At|Client Application ID|Description)\s*:',
    r'^\s*(?:COMPUTERNAME|HOMEPATH|LOCALAPPDATA|PSModulePath|PROCESSOR_|LOGONSERVER|PATHEXT|HOMEDRIVE|SystemRoot|ALLUSERSPROFILE|DriverData|APPDATA|CommonProgram|ProgramFiles|ProgramData|ProgramW|windir|USERDOMAIN|PUBLIC|USERDNSDOMAIN|NUMBER_OF|TMP|TEMP|ComSpec|ChocolateyInstall|OS:|SESSIONNAME)\s*:',
    r'^\s*Enumerating IPv[46] connections',
    r'^\s*Protocol\s+Local Address',
]

# ─────────────────────────────────────────────
# NOISE PATTERNS — LINUX
# ─────────────────────────────────────────────
LIN_NOISE = [
    r'^[╔╚╠╣═─\s]+$',
    r'^\s*╚\s+https?://',
    r'^\s*\S+\s+Not Found\s*$',
    r'^\s*Not Found\s*$',
    r'/snap/core1[89]/',
    r'/snap/core20/',
    r'/snap/snapd/',
    r'-rws[rwx-]+\s+\d+\s+root\s+root.*\s+/usr/bin/(mount|umount|su|newgrp|gpasswd|passwd|chfn|chsh|fusermount)\s*$',
    r'/etc/ssl/certs/',
    r'/etc/pki/',
    r'^\s+(?:inet6?|ether|RX|TX|loop)\s',
    r'^\s+flags=\d+',
    r'^\s*\d+\.\d+\.\d+\.\d+.*\s+dev\s+\w+\s',
    r'^\s*default via',
    r'^\s*org\.freedesktop\.',
    r'^\s*com\.ubuntu\.',
    r'^\s*:\d+\.\d+\s',
    r'^\s*(?:auth|session|account|password)\s+(?:required|sufficient|optional|include)\s',
    r'Caching\s+(?:directories|Writable)',
    r'Starting LinPEAS',
    r'^\s*\w+.*\?\s*\.*\s*No\s*$',
    r"You can't write",
    r'^\s*\[[\+\-\*]\]\s+\S+\s+(?:Not Found|is available)',
]

def make_noise_checker(patterns):
    compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
    def check(line):
        clean = strip_ansi(line).strip()
        if not clean or len(clean) < 3:
            return True
        return any(r.search(clean) for r in compiled)
    return check

# ─────────────────────────────────────────────
# PRIORITY RULES — WINDOWS
# ─────────────────────────────────────────────
WIN_RULES = [
    {
        "priority": 1, "category": "AUTOLOGON CREDENTIALS", "severity": "CRITICAL",
        "patterns": [
            r'Some AutoLogon credentials were found',
            r'DefaultPassword\s*:',
            r'DefaultUserName\s*:',
            r'DefaultDomainName\s*:',
        ],
        "note": "Check DefaultUserName / DefaultPassword / DefaultDomainName lines below",
    },
    {
        "priority": 2, "category": "PLAINTEXT CREDS IN SCRIPTS/LOGS", "severity": "CRITICAL",
        "patterns": [
            r'Command line\s*:.*(?:ConvertTo-SecureString|AsPlainText)',
            r'ConvertTo-SecureString\s+\$env:',
            r'\b(?:password|passwd|pwd)\s*=\s*\S+',
            r'cleartext.*pass',
            r'plaintext.*pass',
            r'vnc.*password',
        ],
        "section_dedup": True,
    },
    {
        "priority": 3, "category": "NTLM HASH CAPTURED", "severity": "CRITICAL",
        "patterns": [
            r'NetNTLMv[12]',
            r'Hash\s*:\s+\S+::\S+:[0-9a-f]{16}:',
        ],
        "note": "Crack with: hashcat -m 5600 hash.txt wordlist.txt",
    },
    {
        "priority": 4, "category": "BACKUP OPERATORS MEMBERSHIP", "severity": "CRITICAL",
        "patterns": [r'Backup\s+Operators'],
        "note": "Can dump NTDS.dit via diskshadow/robocopy — direct path to DA on a DC",
    },
    {
        "priority": 5, "category": "DANGEROUS GROUP MEMBERSHIP", "severity": "CRITICAL",
        "patterns": [
            r'Account\s+Operators',
            r'Server\s+Operators',
            r'Print\s+Operators',
            r'DnsAdmins',
            r'Exchange\s+Windows\s+Permissions',
        ],
        "note": "High-privilege group — check attack paths for this group",
    },
    {
        "priority": 6, "category": "TOKEN PRIVILEGES", "severity": "CRITICAL",
        "patterns": [
            r'SeImpersonatePrivilege',
            r'SeAssignPrimaryTokenPrivilege',
            r'SeBackupPrivilege',
            r'SeRestorePrivilege',
            r'SeDebugPrivilege',
            r'SeTcbPrivilege',
            r'SeCreateTokenPrivilege',
            r'SeTakeOwnershipPrivilege',
            r'SeLoadDriverPrivilege',
        ],
        "note": "Even DISABLED tokens available to Backup Operators — can be enabled",
    },
    {
        "priority": 7, "category": "AD OBJECT CONTROL (GenericAll)", "severity": "CRITICAL",
        "patterns": [
            r'Found \d+ object.*abuse-friendly rights',
            r'GenericAll.*Full control.*reset password',
        ],
        "note": "GenericAll on AD objects = password reset, DCSync, group membership abuse",
    },
    {
        "priority": 8, "category": "UAC DISABLED", "severity": "CRITICAL",
        "patterns": [
            r'EnableLUA\s*[=:]\s*0\b',
            r'ConsentPromptBehaviorAdmin\s*:\s*0\s*-\s*No prompting',
        ],
        "note": "No UAC = admin tokens not filtered — lateral movement trivial",
        "section_dedup": True,
    },
    {
        "priority": 9, "category": "ALWAYS INSTALL ELEVATED", "severity": "CRITICAL",
        "patterns": [
            r'AlwaysInstallElevated.*[=:]\s*(?:1|0x1)',
            r'MSI privesc viable',
        ],
        "note": "Exploit: msfvenom -p windows/x64/shell_reverse_tcp -f msi > evil.msi",
    },
    {
        "priority": 10, "category": "MODIFIABLE SERVICES", "severity": "HIGH",
        "patterns": [
            r'LOOKS LIKE YOU CAN MODIFY OR START/STOP',
            r'GenericExecute \(Start/Stop\)',
        ],
        "note": "Start/Stop rights on services can enable DLL hijacking or binary replacement",
        "section_dedup": True,
    },
    {
        "priority": 11, "category": "UNQUOTED SERVICE PATH", "severity": "HIGH",
        "patterns": [
            r'Unquoted and Space detected',
            r'No quotes and [Ss]pace',
        ],
        "note": "Place malicious exe in the unquoted path prefix to hijack service startup",
    },
    {
        "priority": 12, "category": "DLL HIJACKING FOLDER", "severity": "HIGH",
        "patterns": [r'Possible DLL Hijacking folder'],
        "note": "Writable folder in PATH or service working dir — drop malicious DLL",
    },
    {
        "priority": 13, "category": "WRITABLE HKLM REGISTRY", "severity": "HIGH",
        "patterns": [r'\[!\]\s+HKLM\\'],
        "note": "Writable HKLM keys may allow persistence or privilege escalation",
        "section_dedup": True,
    },
    {
        "priority": 14, "category": "NO ANTIVIRUS / AV EXCLUSIONS", "severity": "HIGH",
        "patterns": [
            r'No AV was detected',
            r'whitelistpaths\s*:\s*C:\\$',
        ],
        "note": "No AV = drop tools freely. C:\\ exclusion = entire drive unscanned",
    },
    {
        "priority": 15, "category": "LSA / CREDENTIAL PROTECTIONS DISABLED", "severity": "HIGH",
        "patterns": [
            r'LSA Protection is not enabled',
            r'CredentialGuard is not enabled',
            r'LAPS not installed',
            r'cachedlogonscount is [1-9]',
        ],
        "note": "LSASS readable — dump with mimikatz sekurlsa::logonpasswords",
    },
    {
        "priority": 16, "category": "POWERSHELL HISTORY FILE", "severity": "HIGH",
        "patterns": [
            r'PS history file\s*:',
            r'ConsoleHost_history\.txt',
        ],
        "note": "Read with: type $env:APPDATA\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
    },
    {
        "priority": 17, "category": "KNOWN CRITICAL CVEs", "severity": "HIGH",
        "patterns": [
            r'CVE-2020-1472',
            r'CVE-2021-1675',
            r'CVE-2021-34527',
            r'CVE-2021-42278',
            r'CVE-2021-42287',
            r'Matched\s+\d+\s+known\s+exploited\s+vulnerabilities',
        ],
        "note": "Prioritise Zerologon (CVE-2020-1472) and PrintNightmare on unpatched DCs",
    },
    {
        "priority": 18, "category": "DPAPI MASTER KEY", "severity": "MEDIUM",
        "patterns": [r'MasterKey\s*:.*Protect\\'],
        "note": "Can decrypt stored credentials — use mimikatz dpapi::masterkey",
    },
    {
        "priority": 19, "category": "LEAKED HANDLES", "severity": "MEDIUM",
        "patterns": [
            r'Reason\s*:\s*(?:TakeOwnership|AllAccess|WriteKey)',
            r'Registry\s*:\s*HKLM\\software\\microsoft\\windows defender',
        ],
        "note": "Handle leak on privileged process — can be used for token impersonation",
    },
]

# ─────────────────────────────────────────────
# PRIORITY RULES — LINUX
# ─────────────────────────────────────────────
LIN_RULES = [
    {
        "priority": 1, "category": "DANGEROUS CAPABILITIES", "severity": "CRITICAL",
        "patterns": [
            r'cap_setuid[+,=]',
            r'cap_dac_override[+,=]',
            r'cap_dac_read_search[+,=]',
            r'cap_sys_admin[+,=]',
            r'cap_sys_ptrace[+,=]',
        ],
        "exclude": [
            # CapBnd/CapInh/CapPrm/CapEff/CapAmb are process capability sets
            # (present on every process) — only binary capabilities matter
            r'^Cap(?:Bnd|Inh|Prm|Eff|Amb)\s*:',
        ],
        "note": "cap_setuid on any binary = instant root via Python/Perl/etc setuid(0)",
    },
    {
        "priority": 2, "category": "SUID BINARY WITH KNOWN CVE", "severity": "CRITICAL",
        "patterns": [
            r'-rws.*--->.*CVE-',
            r'pkexec.*CVE-2021-4034',
            r'PwnKit',
        ],
        "note": "SUID binary flagged with known exploit — check GTFOBins and CVE details",
    },
    {
        "priority": 3, "category": "KERNEL EXPLOIT", "severity": "CRITICAL",
        "patterns": [
            r'CVE:\s+CVE-\d{4}-\d+.*Rank:\s+1',
            r'Kernel vulns found:\s+[1-9]',
            r'CVE-2021-3493',
            r'CVE-2021-22555',
            r'CVE-2022-0847',
            r'CVE-2022-32250',
            r'CVE-2021-4034',
            r'CVE-2016-5195',
            r'CVE-2023-0386',
        ],
        "note": "Kernel exploit available — run linux-exploit-suggester against this kernel",
    },
    {
        "priority": 4, "category": "KNOWN CVEs", "severity": "CRITICAL",
        "patterns": [
            r'VULNERABLE.*CVE-',
            r'Vulnerable to CVE-',
            r'Potentially vulnerable to CVE-',
            r'CVE-2026-41651',
            r'CVE-2026-31431',
            r'CVE-2019-14287',
            r'CVE-2019-16634',
            r'CVE-2021-3156',
        ],
        "note": "Explicitly vulnerable — prioritise exploitation",
    },
    {
        "priority": 5, "category": "SUDO MISCONFIGURATION", "severity": "CRITICAL",
        "patterns": [
            r'\(ALL\)\s+NOPASSWD',
            r'\(ALL\s*:\s*ALL\)\s+ALL',
            r'NOPASSWD.*\ball\b',
            r'\(root\)\s+NOPASSWD',
        ],
        "note": "Check GTFOBins for the specific binary — NOPASSWD entries are often instant root",
    },
    {
        "priority": 6, "category": "SSH PERMIT ROOT LOGIN", "severity": "CRITICAL",
        "patterns": [r'PermitRootLogin\s+yes'],
        "note": "Root can SSH in directly — useful if you find root credentials",
    },
    {
        "priority": 7, "category": "WRITABLE SERVICE / WEB FILES", "severity": "HIGH",
        "patterns": [
            r'/var/www/html/\S+\.py\b',
            r'/var/www/html/\S+\.php\b',
            r'/var/www/html/\S+\.rb\b',
        ],
        "note": "Writable web app source — modify to get RCE as the web service user",
    },
    {
        "priority": 8, "category": "WRITABLE CRON / INIT FILES", "severity": "HIGH",
        "patterns": [
            r'writable.*cron',
            r'cron.*writable',
            r'writable.*systemd',
            r'Uses relative path.*ExecStart',
        ],
        "note": "Writable cron or systemd files run by root — replace with reverse shell",
    },
    {
        "priority": 8, "category": "ROOT-RUN SCRIPT / INOTIFY WATCHER", "severity": "HIGH",
        "patterns": [
            # A root process executing a shell script (classic "writable script
            # triggered by root" privesc, e.g. HTB Pilgrimage malwarescan.sh),
            # or an inotifywait watcher. Excludes standard system rc scripts.
            r'root\s+.*\s+/bin/(?:ba|da)?sh\s+(/\S+\.sh)\b',
            r'root\s+.*\s+(/(?:usr/local|usr/s?bin|opt|home|tmp|var|srv|root)/\S+\.sh)\b',
            r'\binotifywait\b',
            r'\binotify\b.*\.sh\b',
            r'root\s+.*\bwatch(?:er)?\b.*\.sh\b',
        ],
        "exclude": [
            r'/etc/rc\.|/etc/init\.d/|/lib/systemd/|/usr/lib/systemd/',
        ],
        "note": "Root runs a script on a file event. If the script (or a binary it calls) is writable, that's root RCE. Check write perms on the script and everything it invokes.",
    },
    {
        "priority": 9, "category": "INTERESTING SUID BINARY", "severity": "HIGH",
        "patterns": [
            # Only SUID with an actual CVE in the annotation — historical GTFOBins
            # refs like SuSE_9.3/10 or Apple_Mac_OSX are not exploitable here
            r'-rwsr-[xsr-]+\s+\d+\s+\S+\s+\S+.*--->.*CVE-',
        ],
        "exclude": [
            # Standard binaries that always carry historical annotations
            r'/(?:mount|umount|newgrp|passwd|chfn|chsh|su|gpasswd|fusermount|sudo)\s',
        ],
        "note": "Check GTFOBins: https://gtfobins.github.io/",
    },
    {
        "priority": 10, "category": "PRIVILEGED GROUP MEMBERSHIP", "severity": "HIGH",
        "patterns": [
            r'groups=.*\blxd\b',
            r'groups=.*\bdocker\b',
            r'groups=.*\bdisk\b',
            r'uid=\d+.*groups=.*\blxd\b',
            r'uid=\d+.*groups=.*\bdocker\b',
        ],
        "note": "lxd/docker group = root via container escape. disk group = read raw blocks",
    },
    {
        "priority": 11, "category": "WRITABLE SENSITIVE FILES", "severity": "HIGH",
        "patterns": [
            r'Writable passwd file',
            r'Hashes inside passwd',
            r'Can I read shadow.*Yes',
            r'Can I write.*passwd.*Yes',
            r'Credentials in fstab.*Yes',
        ],
        "note": "Writable passwd/shadow = add root user or read password hashes",
    },
    {
        "priority": 12, "category": "HIGH RISK UNIX SOCKET", "severity": "HIGH",
        "patterns": [r'High risk: root-owned and writable Unix socket'],
        "note": "Root-owned writable socket — potential privilege escalation vector",
        "section_dedup": True,
    },
    {
        "priority": 13, "category": "SECURITY PROTECTIONS DISABLED", "severity": "HIGH",
        "patterns": [
            r'SELinux enabled.*No',
            r'sestatus Not Found',
            r'Seccomp.*disabled',
            r'grsecurity.*Not Found',
        ],
        "note": "No MAC controls — exploitation is cleaner",
        "section_dedup": True,
    },
    {
        "priority": 14, "category": "INTERESTING FILES", "severity": "MEDIUM",
        "patterns": [
            r'\.pcap\b',
            r'\.kdbx\b',
            r'\bid_rsa\b',
            r'\bid_ecdsa\b',
            r'\bid_ed25519\b',
            r'password.*\.txt',
            r'vsftpd\.log',
        ],
        "note": "Check these files for credentials or keys",
        "path_dedup": True,
    },
    {
        "priority": 15, "category": "NFS NO_ROOT_SQUASH", "severity": "MEDIUM",
        "patterns": [r'no_root_squash'],
        "note": "Mount share on attacker box, create SUID binary, execute on target as root",
    },
]

# ─────────────────────────────────────────────
# FINDING CLASS
# ─────────────────────────────────────────────
class Finding:
    def __init__(self, rule, raw_line, section, context_lines, severity_override=None):
        self.priority      = rule['priority']
        self.category      = rule['category']
        self.severity      = severity_override or rule['severity']
        self.note          = rule.get('note', '')
        self.section_dedup = rule.get('section_dedup', False)
        self.path_dedup    = rule.get('path_dedup', False)
        self.raw_line      = strip_ansi(raw_line).strip()
        self.section       = section
        self.context       = self._clean_context(context_lines)
        self.count         = 1
        self.extra_lines   = []
        self.dedup_key     = self._make_dedup_key()

    def _clean_context(self, lines):
        out = []
        for l in lines:
            c = strip_ansi(l).strip()
            if not c or len(c) < 4:
                continue
            if re.match(r'^[╔╚╠╣═─\s=\-\*%]{4,}$', c):
                continue
            if re.match(r'^\s*[Z%╚]\s', c):
                continue
            if re.match(r'^\s*(?:TCP|UDP)\s+[\d\.\:\[\]]', c):
                continue
            if re.match(r'^\s*╚\s+https?://', c):
                continue
            if '/snap/core1' in c or '/snap/core20/' in c:
                continue
            out.append(c)
            if len(out) >= 5:
                break
        return out

    def _extract_path(self):
        # Pull the first absolute path out of the line for path-based dedup
        m = re.search(r'(/[\w./\-]+)', self.raw_line)
        return m.group(1) if m else self.raw_line

    def _make_dedup_key(self):
        if self.section_dedup:
            return f"{self.category}::{self.section[:60]}"
        if self.path_dedup:
            # Collapse the same file path appearing across many sections
            return f"{self.category}::{self._extract_path()}"
        n = re.sub(r'[A-Za-z]:\\[^\s,]+', '<PATH>', self.raw_line)
        n = re.sub(r'S-1-5-\d+-[\d-]+', '<SID>', n)
        n = re.sub(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', '<IP>', n)
        n = re.sub(r'/home/\w+', '<HOME>', n)
        n = re.sub(r'\s+', ' ', n).lower().strip()
        return f"{self.category}::{n[:100]}"

    def to_dict(self):
        return {
            "priority":  self.priority,
            "category":  self.category,
            "severity":  self.severity,
            "section":   self.section,
            "finding":   self.raw_line,
            "note":      self.note,
            "count":     self.count,
            "extra":     self.extra_lines,
            "context":   self.context,
        }


# ─────────────────────────────────────────────
# TOKEN-STATE SEVERITY (Windows token privileges)
# A privilege that is present but DISABLED is not immediately usable.
# Downgrade CRITICAL → HIGH so START HERE ranks enabled tokens first,
# but never drop it below HIGH — Backup Operators etc can re-enable.
# ─────────────────────────────────────────────
def token_severity(rule, clean_line):
    if rule['category'] != 'TOKEN PRIVILEGES':
        return None
    # State sits on the same line: "SeImpersonatePrivilege: DISABLED"
    if re.search(r':\s*DISABLED\b', clean_line, re.IGNORECASE):
        return 'HIGH'
    if re.search(r'SE_PRIVILEGE_ENABLED', clean_line):
        return 'CRITICAL'
    return None

# ─────────────────────────────────────────────
# CONTENT-BASED SECRET SCANNER (Linux)
#
# Filename matching (id_rsa, .pcap) misses the highest-value creds, which
# live as literal values *inside* ordinarily-named config files
# (database.json, .env, wp-config.php, settings.py). This pass reads those
# values, but only inside sections where LinPEAS dumps file contents, and
# rejects the two big false-positive sources: env-var/template placeholders
# and package/log noise.
# ─────────────────────────────────────────────

# key = value  /  "key": "value"  — capture the key and the literal value.
# The [\'"]? after the key handles JSON, where a closing quote sits between
# the key and the colon:  "password": "secret"
SECRET_KV = re.compile(
    r'(?i)\b(pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?key|'
    r'secret[_-]?key|auth[_-]?token|token|db[_-]?pass\w*)\b'
    r'[\'"]?\s*[:=]\s*[\'"]?([^\'"\s,;}{]+)'
)

# Sections where LinPEAS prints raw file contents — only scan inside these.
SECRET_SECTION_HINTS = (
    'analyzing', 'searching', 'interesting', 'files', 'config',
    'credential', 'password', 'env', 'web files', 'backup',
)

# Path fragments that are almost always noise or test fixtures.
SECRET_PATH_EXCLUDE = re.compile(
    r'(?i)(?:'
    r'node_modules|/tests?/|/fixtures?/|resources/files/|'
    r'dpkg\.log|bootstrap\.log|/apt/|base-passwd|'
    r'/usr/share/doc|/usr/lib/python|dist-packages|site-packages|'
    r'\.sample\b|example|/man\d?/|changelog'
    r')'
)

# Template / env-var placeholder — the whole point of the prod-vs-dev split.
SECRET_PLACEHOLDER = re.compile(r'\$\{|\{\{|%\w+%|<%|process\.env')

# Values that are configuration syntax or literals, never real secrets.
# Covers nsswitch/PAM tokens, JSON/YAML booleans, and common config words.
SECRET_STOPWORDS = {
    '', 'null', 'none', 'nil', 'false', 'true', 'changeme', 'yes', 'no',
    'x', 'password', 'passwd', 'root', 'admin', 'user', 'default', 'enable',
    'enabled', 'disable', 'disabled', 'required', 'requisite', 'sufficient',
    'optional', 'include', 'files', 'systemd', 'compat', 'dns', 'nis',
    'shadow', 'group', 'db', 'ldap', 'mymachines', 'resolve', 'myhostname',
    'string', 'boolean', 'integer', 'number', 'object', 'array', 'value',
    'example', 'test', 'sample', 'localhost', 'undefined', 'empty',
    'auto', 'on', 'off', 'set', 'unset', 'lock', 'nologin',
}

def is_real_secret(value):
    if not value:
        return False
    # Strip quotes and trailing config/JSON punctuation before judging
    v = value.strip().strip('\'"').rstrip(',;:{}()[]').strip().strip('\'"')
    low = v.lower()
    if low in SECRET_STOPWORDS:
        return False
    if len(v) < 6:               # real creds are rarely shorter; cuts noise
        return False
    if SECRET_PLACEHOLDER.search(value):
        return False
    # Reject multi-word values — secrets don't contain spaces; config lines do
    # (e.g. "files systemd", "required pam_unix.so")
    if ' ' in v:
        return False
    # Reject pure lowercase dictionary-ish words (config tokens); require a
    # secret to have some entropy signal: a digit, uppercase, or symbol.
    if v.islower() and v.isalpha():
        return False
    # Reject filenames / module names (pam_unix.so, libnss_files.so.2, etc.)
    if re.search(r'\.(?:so|conf|cfg|py|sh|txt|log|service|target|mount|pl|rb)\b', low):
        return False
    if re.match(r'^[a-z_]+\.[a-z0-9_.]+$', low):   # dotted lowercase module name
        return False
    return True

def section_is_scannable(section):
    s = section.lower()
    return any(h in s for h in SECRET_SECTION_HINTS)

def parse_console_users(lines):
    """
    Parse the 'Users with console' section into a set of usernames.
    A found credential whose username matches one of these is a probable
    privesc lead (password reuse), not a dead-end service credential.
    """
    users = set()
    in_section = False
    for line in lines:
        clean = strip_ansi(line).strip()
        sec = detect_section(line)
        if sec:
            in_section = 'users with console' in sec.lower()
            continue
        if in_section:
            # Format: nathan:x:1001:1001::/home/nathan:/bin/bash
            m = re.match(r'^([a-z_][a-z0-9_-]{0,31}):.*:(?:/[\w/]+)?/(?:bash|sh|zsh|ksh|fish)\s*$', clean)
            if m:
                users.add(m.group(1))
    return users

def scan_secrets(lines, console_users):
    """
    Section-scoped content secret scan. Groups adjacent host/port/user/pass
    keys from the same file block into one finding. Correlates the username
    against console users and annotates (does NOT auto-promote to CRITICAL —
    reuse is a lead to test, not a confirmed path).
    Returns a list of dicts consumed as synthetic findings.
    """
    results         = []
    current_section = 'Unknown'
    current_path    = None
    block           = {}
    block_path      = None
    block_section   = None

    def flush_block():
        nonlocal block, block_path, block_section
        if not block:
            return
        secret_keys = [k for k in block if re.search(r'pass|secret|token|key', k, re.I)]
        if not secret_keys:
            block = {}
            return
        username = block.get('username') or block.get('user') or block.get('uid')
        corr = username if (username and username in console_users) else None
        parts = []
        for k in ('host', 'hostname', 'port', 'database', 'db', 'username', 'user'):
            if k in block:
                parts.append(f"{k}={block[k]}")
        for sk in secret_keys:
            parts.append(f"{sk}={block[sk]}")
        results.append({
            'path':     block_path or 'unknown file',
            'section':  block_section or current_section,
            'summary':  '  '.join(parts),
            'username': username,
            'correlated_user': corr,
        })
        block = {}

    for line in lines:
        clean = strip_ansi(line).strip()

        sec = detect_section(line)
        if sec:
            flush_block()
            current_section = sec
            current_path    = None
            block_path      = None
            block_section   = None
            continue

        if not section_is_scannable(current_section):
            continue

        # Track the file path a block belongs to (LinPEAS prints the path,
        # then the file's contents beneath it)
        pathm = re.search(
            r'(/[\w./\-]+\.(?:json|env|conf|cfg|ini|yml|yaml|xml|php|py|properties|txt|sh|js))\b',
            clean)
        if pathm:
            flush_block()
            current_path  = pathm.group(1)
            block_path    = current_path
            block_section = current_section

        if SECRET_PATH_EXCLUDE.search(clean):
            continue

        # Grouping keys (host/port/user/database) even if not themselves secret
        gm = re.match(
            r'(?i)[\'"\s]*\b(host|hostname|port|database|db|user(?:name)?|uid)\b'
            r'[\'"]?\s*[:=]\s*[\'"]?([^\'"\s,;}{]+)', clean)
        if gm:
            if block_path is None:
                block_path    = current_path
                block_section = current_section
            block[gm.group(1).lower()] = gm.group(2)

        # Secret key/value
        for m in SECRET_KV.finditer(clean):
            key, val = m.group(1).lower(), m.group(2)
            if not is_real_secret(val):
                continue
            if block_path is None:
                block_path    = current_path or 'unknown file'
                block_section = current_section
            block[key] = val

    flush_block()
    return results

# ─────────────────────────────────────────────
# CONTENT-BASED SECRET SCANNER (Windows)
#
# Windows equivalent of the Linux scanner. The high-value target is the
# .NET connection string — one line, semicolon-delimited, carrying the SQL
# username and password together:
#   Server=x;Database=y;User ID=sa;Password=P@ss123
# Also handles appsettings.json, web.config <add key.../>, .env, .ini,
# and PowerShell/batch variable assignments.
# ─────────────────────────────────────────────

# Windows sections where PEAS prints file contents or config.
WIN_SECRET_SECTION_HINTS = (
    'analyzing', 'searching', 'interesting', 'files', 'config',
    'credential', 'password', 'connection', 'web.config', 'iis',
    'unattend', 'powershell', 'registry', 'sam', 'autologon',
)

# key=value assignments in .env / .ini / appsettings / ps1 / bat
WIN_SECRET_KV = re.compile(
    r'(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|'
    r'secret[_-]?key|auth[_-]?token|token|client[_-]?secret|'
    r'connectionstring)\b[\'"]?\s*[:=]\s*[\'"]?([^\'"\r\n]+?)[\'"]?\s*$'
)

# Fields inside a .NET connection string (semicolon-delimited)
CONNSTR_FIELD = re.compile(
    r'(?i)\b(User\s*ID|Uid|Password|Pwd|Initial\s*Catalog|Database|'
    r'Data\s*Source|Server|Address)\s*=\s*([^;\'"]+)'
)

# MSBuild/PowerShell/env placeholders to reject
WIN_PLACEHOLDER = re.compile(r'\$\(|\{\{|%\w+%|\$env:|<%|__\w+__')

def parse_windows_users(lines):
    """
    Parse local Windows usernames from the WinPEAS user enumeration.
    Used to correlate found SQL/service credentials against real accounts.
    """
    users = set()
    in_section = False
    for line in lines:
        clean = strip_ansi(line).strip()
        sec = detect_section(line)
        if sec:
            s = sec.lower()
            in_section = ('local users' in s or 'users information' in s
                          or 'display information about local users' in s)
            continue
        if in_section:
            # "User Name : svc_backup" or a bare token line
            m = re.search(r'User\s*Name\s*:\s*([A-Za-z0-9._\-]+)', clean, re.IGNORECASE)
            if m:
                users.add(m.group(1).lower())
    return users

def parse_connection_string(line):
    """Extract user/password/catalog/source from a .NET connection string."""
    fields = {}
    for m in CONNSTR_FIELD.finditer(line):
        k = re.sub(r'\s+', '', m.group(1)).lower()
        v = m.group(2).strip()
        fields[k] = v
    return fields

def scan_secrets_windows(lines, win_users):
    """
    Windows content secret scan. Connection strings are parsed field-by-field
    so the SQL username and password surface together. Correlates the SQL/
    config username against local Windows users as a reuse lead (HIGH), never
    an auto-CRITICAL.
    """
    results         = []
    current_section = 'Unknown'
    current_path    = None

    for line in lines:
        clean = strip_ansi(line).strip()

        sec = detect_section(line)
        if sec:
            current_section = sec
            current_path    = None
            continue

        if not any(h in current_section.lower() for h in WIN_SECRET_SECTION_HINTS):
            continue

        # Track a config file path
        pathm = re.search(
            r'([A-Za-z]:\\[\w\\.\- ]+\.(?:config|json|xml|ini|env|ps1|bat|txt))\b', clean)
        if pathm:
            current_path = pathm.group(1)

        if SECRET_PATH_EXCLUDE.search(clean):
            continue

        # 1. Connection string on this line
        if re.search(r'(?i)(?:User\s*ID|Uid)\s*=', clean) and re.search(r'(?i)(?:Password|Pwd)\s*=', clean):
            fields = parse_connection_string(clean)
            pwd = fields.get('password') or fields.get('pwd')
            if pwd and is_real_secret(pwd) and not WIN_PLACEHOLDER.search(pwd):
                user = fields.get('userid') or fields.get('uid')
                parts = []
                for k in ('datasource', 'server', 'address', 'initialcatalog', 'database'):
                    if k in fields:
                        parts.append(f"{k}={fields[k]}")
                if user:
                    parts.append(f"user={user}")
                parts.append(f"password={pwd}")
                corr = user.lower() if (user and user.lower() in win_users) else None
                results.append({
                    'path':     current_path or 'connection string',
                    'section':  current_section,
                    'summary':  '  '.join(parts),
                    'username': user,
                    'correlated_user': corr,
                })
            continue

        # 2. Plain key=value secret
        m = WIN_SECRET_KV.search(clean)
        if m:
            key, val = m.group(1).lower(), m.group(2).strip()
            if is_real_secret(val) and not WIN_PLACEHOLDER.search(val):
                results.append({
                    'path':     current_path or 'config file',
                    'section':  current_section,
                    'summary':  f"{key}={val}",
                    'username': None,
                    'correlated_user': None,
                })

    return results

# ─────────────────────────────────────────────
# INTERESTING LOCAL SERVICES (loopback-only)
#
# A service bound to 127.0.0.1 is only reachable from this foothold — it
# won't be in an external nmap scan, and it's exactly what a found local
# credential can be tested against. Port→service is a GUESS (never asserted)
# and the map is deliberately tiny: only services where local-only creds
# actually matter.
# ─────────────────────────────────────────────
LOCAL_SERVICE_PORTS = {
    '3306':  'MySQL/MariaDB',
    '5432':  'PostgreSQL',
    '1433':  'MSSQL',
    '1521':  'Oracle DB',
    '6379':  'Redis',
    '27017': 'MongoDB',
    '5984':  'CouchDB',
    '9200':  'Elasticsearch',
    '11211': 'Memcached',
    '8000':  'web/app server',
    '8080':  'web/app server',
    '3000':  'web/app server (Node/Strapi)',
    '5000':  'web/app server',
}

def scan_local_services(lines):
    """
    Find services listening on loopback only. Returns a list of
    (port, addr, guess) tuples. Never asserts the service — always 'possible'.
    Handles both Linux (127.0.0.1:3306) and Windows netstat (127.0.0.1   3306)
    address/port formats.
    """
    found = {}
    for line in lines:
        clean = strip_ansi(line).strip()
        # Must look like a listener line, not arbitrary text
        if not re.search(r'(?i)\b(LISTEN|LISTENING|tcp|udp)\b', clean):
            continue
        # Linux: 127.0.0.1:3306   Windows: 127.0.0.1<spaces>3306
        m = re.search(r'\b(127\.0\.0\.1|::1|localhost)(?:[:.]|\s+)(\d{2,5})\b', clean)
        if not m:
            continue
        port = m.group(2)
        if port in LOCAL_SERVICE_PORTS and port not in found:
            found[port] = (port, m.group(1), LOCAL_SERVICE_PORTS[port])
    return list(found.values())

# ─────────────────────────────────────────────
# PARSER
# ─────────────────────────────────────────────
def parse_file(filepath, os_mode):
    with open(filepath, 'rb') as f:
        bom = f.read(4)

    if bom[:2] in (b'\xff\xfe', b'\xfe\xff'):
        enc = 'utf-16'
    elif bom[:3] == b'\xef\xbb\xbf':
        enc = 'utf-8-sig'
    else:
        enc = 'utf-8'

    with open(filepath, 'r', encoding=enc, errors='replace') as f:
        raw = f.read()

    raw   = raw.lstrip('\ufeff')
    lines = [l.rstrip('\r') for l in raw.splitlines()]
    ansi_mode = 'ANSI' if has_ansi(raw) else 'PLAINTEXT'

    rules        = WIN_RULES if os_mode == 'windows' else LIN_RULES
    is_noise     = make_noise_checker(WIN_NOISE if os_mode == 'windows' else LIN_NOISE)
    # Linux uses red+yellow as high signal; Windows uses red only
    colour_check = is_red_ansi if os_mode == 'windows' else is_red_yellow_ansi

    # Synthetic rule for red lines that match no pattern — this is where
    # findings the ruleset is blind to actually surface. Runs AFTER noise
    # filtering and only when nothing else matched, capped at MEDIUM.
    RED_BUCKET = {
        "priority": 90,
        "category": UNCATEGORISED_CAT,
        "severity": "MEDIUM",
        "patterns": [],
        "note": "PEAS painted these red/yellow but no rule matched — review for findings the ruleset misses",
        "section_dedup": True,
    }

    # The red bucket only fires on lines that look security-relevant. Without
    # this gate, LinPEAS -a (which colours large PAM/GPG/postfix/syslog/cron
    # dumps) turns the bucket into a copy of the raw file. A line must contain
    # at least one of these to be surfaced as uncategorised-red.
    RED_KEYWORDS = re.compile(
        r'(?i)(?:pass|pwd|secret|token|cred|key\b|apikey|api_key|'
        r'CVE-|vulnerab|exploit|writ(?:able|e access)|NOPASSWD|sudo|'
        r'SUID|SGID|capab|root\b|admin|hash|private|backup|'
        r'\.ssh|id_rsa|shadow|/etc/passwd|unquoted|hijack|impersonat)'
    )

    # Sections that LinPEAS -a fills with coloured but low-value content.
    # These never feed the red bucket (rules still run inside them).
    RED_SECTION_SKIP = (
        'pam auth', 'pgp', 'gpg', 'postfix', 'syslog', 'dovecot',
        'apache modules', 'php exec', 'd-bus', 'dbus', 'kerberos conf',
        'ldap conf', 'analyzing ldap', 'cron', 'systemd path',
        'environment', 'boot', 'grub', 'nfs exports check',
    )

    def red_section_skipped(section):
        s = section.lower()
        return any(h in s for h in RED_SECTION_SKIP)

    findings        = []
    current_section = 'Unknown'
    CONTEXT_WINDOW  = 6

    def rule_matches(rule, clean_line):
        # Honour per-rule exclude list first
        for ex in rule.get('exclude', []):
            if re.search(ex, clean_line, re.IGNORECASE):
                return False
        for pattern in rule['patterns']:
            if re.search(pattern, clean_line, re.IGNORECASE):
                return True
        return False

    for i, line in enumerate(lines):
        clean = strip_ansi(line).strip()

        sec = detect_section(line)
        if sec:
            current_section = sec
            continue

        if is_noise(line):
            continue

        if not clean:
            continue

        context_block = lines[i+1 : i+1+CONTEXT_WINDOW]
        matched       = False

        # Pattern matching — the colour state no longer gates matching,
        # it only feeds the uncategorised-red bucket below.
        for rule in rules:
            if rule_matches(rule, clean):
                sev_override = token_severity(rule, clean)
                findings.append(Finding(rule, line, current_section,
                                        context_block, severity_override=sev_override))
                matched = True
                break

        # Uncategorised-red bucket: line is painted red/yellow by PEAS,
        # survived noise filtering, but no rule claimed it. Gated so it
        # surfaces only security-relevant lines, not -a content dumps.
        if (not matched and ansi_mode == 'ANSI' and colour_check(line)
                and not red_section_skipped(current_section)
                and RED_KEYWORDS.search(clean)):
            findings.append(Finding(RED_BUCKET, line, current_section, context_block))

    # ── Content-based secret scan ──
    # PEAS does not colour-highlight config-file contents, so the red bucket
    # is structurally blind to config-embedded secrets. These dedicated passes
    # read literal values inside config files instead.

    # Local loopback services first, so found credentials can be correlated
    # against a service that's actually listening.
    local_services = scan_local_services(lines)
    svc_by_port    = {p: guess for (p, addr, guess) in local_services}

    def service_note(summary):
        # If the credential block references a loopback port we detected,
        # add a "matching service detected" confirmation line.
        s = summary.lower()
        # Direct port match (Linux config with explicit port)
        for port, guess in svc_by_port.items():
            if re.search(rf'[:.]{port}\b', summary) or f"port={port}" in s:
                return (f"  Matching local service detected: possible {guess} "
                        f"on 127.0.0.1:{port} — test creds here")
        # DB connection string referencing loopback but no explicit port
        # (e.g. MSSQL 'Server=127.0.0.1' defaults to 1433). Only link a DB
        # cred to a DB service to stay conservative.
        db_ports = {'3306', '5432', '1433', '1521', '27017'}
        refs_loopback = ('127.0.0.1' in summary or 'localhost' in s)
        looks_db = any(k in s for k in ('server=', 'data source=', 'database=', 'initial catalog='))
        if refs_loopback and looks_db:
            for port, guess in svc_by_port.items():
                if port in db_ports:
                    return (f"  Loopback DB credential and a possible {guess} "
                            f"on 127.0.0.1:{port} were both found — likely testable here")
        return ""

    if os_mode == 'linux':
        users = parse_console_users(lines)
        hits  = scan_secrets(lines, users)
        reuse_verb = 'su'
    else:
        users = parse_windows_users(lines)
        hits  = scan_secrets_windows(lines, users)
        reuse_verb = 'runas'

    for hit in hits:
        svc = service_note(hit['summary'])
        if hit['correlated_user']:
            sev  = 'HIGH'
            note = (f"Secret in config file. Username '{hit['correlated_user']}' "
                    f"matches a local user — possible password reuse, "
                    f"test with: {reuse_verb} {hit['correlated_user']}")
        else:
            sev  = 'MEDIUM'
            note = "Literal secret found inside a config file — verify and test"
        if svc:
            note += "." + svc

        secret_rule = {
            "priority": 6,
            "category": "SECRET IN CONFIG FILE",
            "severity": sev,
            "patterns": [],
            "note": note,
        }
        display = f"{hit['path']}  ->  {hit['summary']}"
        findings.append(Finding(secret_rule, display, hit['section'], []))

    # ── Interesting local services (loopback-only) ──
    # INFO severity — context, not a finding to action on its own. Only shows
    # services bound to 127.0.0.1 that an external scan would never see.
    if local_services:
        svc_rule = {
            "priority": 95,
            "category": "INTERESTING LOCAL SERVICES (loopback only)",
            "severity": "INFO",
            "patterns": [],
            "note": "Bound to 127.0.0.1 — only reachable from this host. Service names are guesses; confirm manually.",
            "section_dedup": False,
        }
        for (port, addr, guess) in local_services:
            display = f"{addr}:{port}  possible {guess}"
            findings.append(Finding(svc_rule, display, 'Active Ports', []))

    return findings, ansi_mode

# ─────────────────────────────────────────────
# DEDUPLICATION
# ─────────────────────────────────────────────
def deduplicate(findings):
    seen = {}
    for f in findings:
        if f.dedup_key in seen:
            seen[f.dedup_key].count += 1
            if (f.section_dedup or f.path_dedup) and f.raw_line not in seen[f.dedup_key].extra_lines:
                seen[f.dedup_key].extra_lines.append(f.raw_line)
        else:
            seen[f.dedup_key] = f
    return sorted(seen.values(), key=lambda x: (x.priority, x.raw_line))

# ─────────────────────────────────────────────
# DISPLAY
# ─────────────────────────────────────────────
SEV_COLOUR = {
    'CRITICAL': C.RED    + C.BOLD,
    'HIGH':     C.YELLOW + C.BOLD,
    'MEDIUM':   C.CYAN,
    'INFO':     C.DIM,
}

SEV_RANK = {'CRITICAL': 3, 'HIGH': 2, 'MEDIUM': 1, 'INFO': 0}

def max_severity(findings_list):
    """Return the highest severity present in a list of findings."""
    return max(findings_list, key=lambda f: SEV_RANK.get(f.severity, 0)).severity

def sev_tag(severity):
    col = SEV_COLOUR.get(severity, C.RESET)
    pad = ' ' * max(0, 8 - len(severity))
    return f"{col}[{severity}]{pad}{C.RESET}"

def render(findings, filepath, ansi_mode, os_mode, show_uncategorised=False):
    W        = 68
    filename = os.path.basename(filepath)

    # Separate the uncategorised-red safety-net bucket. Hidden from stdout by
    # default — it's a "might contain something" net, not a finding list, and
    # under -a it can be large. Shown inline only with --show-uncategorised.
    uncat        = [f for f in findings if f.category == UNCATEGORISED_CAT]
    uncat_count  = sum(1 + len(f.extra_lines) for f in uncat)
    if not show_uncategorised:
        findings = [f for f in findings if f.category != UNCATEGORISED_CAT]

    crit     = sum(1 for f in findings if f.severity == 'CRITICAL')
    high     = sum(1 for f in findings if f.severity == 'HIGH')
    med      = sum(1 for f in findings if f.severity == 'MEDIUM')
    info     = sum(1 for f in findings if f.severity == 'INFO')
    total    = len(findings)
    os_label = 'Windows (WinPEAS)' if os_mode == 'windows' else 'Linux (LinPEAS)'

    print()
    print(C.BOLD + C.WHITE + '=' * W + C.RESET)
    print(C.BOLD + C.WHITE + '  PEASEATER  --  PEAS Output Analyser'.center(W) + C.RESET)
    print(C.DIM  + '-' * W + C.RESET)
    print(f"  File    : {filename}")
    print(f"  OS      : {os_label}")
    print(f"  Capture : {ansi_mode}")
    info_part = f"  {C.DIM}INFO: {info}{C.RESET}" if info else ""
    print(f"  Unique  : {total} findings  |  "
          f"{C.RED+C.BOLD}CRITICAL: {crit}{C.RESET}  "
          f"{C.YELLOW+C.BOLD}HIGH: {high}{C.RESET}  "
          f"{C.CYAN}MEDIUM: {med}{C.RESET}{info_part}")
    print(C.BOLD + C.WHITE + '=' * W + C.RESET)

    # ── START HERE ────────────────────────────
    # Use the highest severity within each category so an enabled
    # (CRITICAL) token isn't hidden behind a disabled (HIGH) one.
    cat_max_sev = {}
    cat_order   = []
    for f in findings:
        if f.category not in cat_max_sev:
            cat_max_sev[f.category] = f.severity
            cat_order.append(f.category)
        elif SEV_RANK.get(f.severity, 0) > SEV_RANK.get(cat_max_sev[f.category], 0):
            cat_max_sev[f.category] = f.severity

    start_here_cats = [(cat, cat_max_sev[cat]) for cat in cat_order
                       if cat_max_sev[cat] in ('CRITICAL', 'HIGH')]

    if start_here_cats:
        print()
        print(C.BOLD + C.GREEN + '=== START HERE ' + '=' * (W - 16) + C.RESET)
        for cat, sev in start_here_cats:
            col = SEV_COLOUR.get(sev, C.RESET)
            print(f"  {col}>{C.RESET} {sev_tag(sev)} {cat}")
        print(C.BOLD + C.GREEN + '=' * W + C.RESET)

    # ── Full findings ─────────────────────────
    print()
    print(C.BOLD + C.WHITE + '=== FULL FINDINGS ' + '=' * (W - 19) + C.RESET)

    grouped   = defaultdict(list)
    seen_cats = []
    for f in findings:
        grouped[f.category].append(f)
        if f.category not in seen_cats:
            seen_cats.append(f.category)

    for cat in seen_cats:
        cat_findings = grouped[cat]
        # Sort within category so CRITICAL findings show first
        cat_findings.sort(key=lambda f: -SEV_RANK.get(f.severity, 0))
        sev  = max_severity(cat_findings)
        col  = SEV_COLOUR.get(sev, C.RESET)
        note = cat_findings[0].note

        print()
        print(col + f"  [{sev}] {cat}" + C.RESET)
        if note:
            print(f"  {C.DIM}NOTE: {note}{C.RESET}")
        print(C.DIM + '  ' + '-' * 52 + C.RESET)

        group_mixed = len(set(f.severity for f in cat_findings)) > 1
        # Never truncate credential findings — the value is the whole point
        no_truncate = cat_findings[0].category == 'SECRET IN CONFIG FILE'

        for f in cat_findings:
            if no_truncate:
                raw = f.raw_line
            else:
                raw = f.raw_line[:130] + ('...' if len(f.raw_line) > 130 else '')
            # In a mixed-severity group, mark each finding with its own colour/tag
            fcol = SEV_COLOUR.get(f.severity, C.RESET) if group_mixed else col
            tag  = f"{fcol}[{f.severity}]{C.RESET} " if group_mixed else ''

            if (f.section_dedup or f.path_dedup) and f.extra_lines:
                all_lines = [f.raw_line] + f.extra_lines
                label = f"section: {f.section}" if f.section_dedup else "across multiple sections"
                print(f"  {fcol}*{C.RESET} {tag}{len(all_lines)} items  —  {C.DIM}{label}{C.RESET}")
                for item in all_lines[:12]:
                    item = item[:120] + ('...' if len(item) > 120 else '')
                    print(f"    {fcol}-{C.RESET} {item}")
                if len(all_lines) > 12:
                    print(f"    {C.DIM}  ... and {len(all_lines) - 12} more{C.RESET}")
            else:
                dup = f"  (x{f.count})" if f.count > 1 else ''
                print(f"  {fcol}*{C.RESET} {tag}{raw}{C.DIM}{dup}{C.RESET}")
                print(f"    {C.DIM}section: {f.section}{C.RESET}")
                for cl in f.context:
                    cl = cl[:110] + ('...' if len(cl) > 110 else '')
                    print(f"    {C.DIM}  {cl}{C.RESET}")
            print()

    print(C.BOLD + C.WHITE + '=' * W + C.RESET)
    if uncat_count and not show_uncategorised:
        print(f"  {C.DIM}[i] {uncat_count} uncategorised red/yellow line"
              f"{'s' if uncat_count != 1 else ''} not shown — "
              f"rerun with --show-uncategorised to review{C.RESET}")
    print(C.DIM + '  Always verify findings manually before exploitation.' + C.RESET)
    print(C.BOLD + C.WHITE + '=' * W + C.RESET)
    print()

# ─────────────────────────────────────────────
# STRUCTURED OUTPUT (--json / --md)
# ─────────────────────────────────────────────
def write_json(findings, filepath, ansi_mode, os_mode, outpath):
    import json
    data = {
        "source_file": os.path.basename(filepath),
        "os":          os_mode,
        "capture":     ansi_mode,
        "counts": {
            "total":    len(findings),
            "critical": sum(1 for f in findings if f.severity == 'CRITICAL'),
            "high":     sum(1 for f in findings if f.severity == 'HIGH'),
            "medium":   sum(1 for f in findings if f.severity == 'MEDIUM'),
            "info":     sum(1 for f in findings if f.severity == 'INFO'),
        },
        "findings": [f.to_dict() for f in findings],
    }
    with open(outpath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)
    print(f"[+] JSON written to {outpath}")


def write_markdown(findings, filepath, ansi_mode, os_mode, outpath):
    os_label = 'Windows (WinPEAS)' if os_mode == 'windows' else 'Linux (LinPEAS)'
    crit = sum(1 for f in findings if f.severity == 'CRITICAL')
    high = sum(1 for f in findings if f.severity == 'HIGH')
    med  = sum(1 for f in findings if f.severity == 'MEDIUM')

    lines = []
    lines.append(f"# PEASEATER findings — {os.path.basename(filepath)}")
    lines.append("")
    lines.append(f"- **OS:** {os_label}")
    lines.append(f"- **Capture:** {ansi_mode}")
    lines.append(f"- **Findings:** {len(findings)}  "
                 f"(CRITICAL: {crit}, HIGH: {high}, MEDIUM: {med})")
    lines.append("")

    # START HERE — use max severity per category
    cat_max, cat_order = {}, []
    for f in findings:
        if f.category not in cat_max:
            cat_max[f.category] = f.severity
            cat_order.append(f.category)
        elif SEV_RANK.get(f.severity, 0) > SEV_RANK.get(cat_max[f.category], 0):
            cat_max[f.category] = f.severity

    start = [(c, cat_max[c]) for c in cat_order if cat_max[c] in ('CRITICAL', 'HIGH')]
    if start:
        lines.append("## Start here")
        lines.append("")
        for cat, sev in start:
            lines.append(f"- **[{sev}]** {cat}")
        lines.append("")

    # Full findings grouped by category
    lines.append("## Full findings")
    lines.append("")
    grouped, order = defaultdict(list), []
    for f in findings:
        grouped[f.category].append(f)
        if f.category not in order:
            order.append(f.category)

    for cat in order:
        cf  = grouped[cat]
        cf.sort(key=lambda f: -SEV_RANK.get(f.severity, 0))
        sev = max_severity(cf)
        lines.append(f"### [{sev}] {cat}")
        if cf[0].note:
            lines.append(f"> {cf[0].note}")
        lines.append("")
        group_mixed = len(set(f.severity for f in cf)) > 1
        for f in cf:
            tag = f"**[{f.severity}]** " if group_mixed else ''
            if (f.section_dedup or f.path_dedup) and f.extra_lines:
                all_lines = [f.raw_line] + f.extra_lines
                label = f"section: {f.section}" if f.section_dedup else "across multiple sections"
                lines.append(f"- {tag}{len(all_lines)} items ({label}):")
                for item in all_lines[:20]:
                    lines.append(f"    - `{item}`")
                if len(all_lines) > 20:
                    lines.append(f"    - ... and {len(all_lines) - 20} more")
            else:
                dup = f" (x{f.count})" if f.count > 1 else ''
                lines.append(f"- {tag}`{f.raw_line}`{dup}  ")
                lines.append(f"  _section: {f.section}_")
        lines.append("")

    with open(outpath, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print(f"[+] Markdown written to {outpath}")

# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='PEASEATER — WinPEAS & LinPEAS Output Analyser',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python3 peaseater.py output.txt              # auto-detect OS
  python3 peaseater.py output.txt --windows    # force Windows mode
  python3 peaseater.py output.txt --linux      # force Linux mode
  python3 peaseater.py output.txt --json out.json --md out.md
  python3 peaseater.py output.txt --show-uncategorised   # include the red-bucket net
        """
    )
    parser.add_argument('file', help='Path to PEAS output file')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--windows', action='store_true', help='Force Windows (WinPEAS) mode')
    group.add_argument('--linux',   action='store_true', help='Force Linux (LinPEAS) mode')
    parser.add_argument('--json', metavar='PATH', nargs='?', const='AUTO',
                        help='Write findings as JSON (default: <file>.peaseater.json)')
    parser.add_argument('--md',   metavar='PATH', nargs='?', const='AUTO',
                        help='Write findings as Markdown (default: <file>.peaseater.md)')
    parser.add_argument('--quiet', action='store_true',
                        help='Suppress stdout report (use with --json/--md)')
    parser.add_argument('--show-uncategorised', '--show-uncategorized',
                        dest='show_uncategorised', action='store_true',
                        help='Show the uncategorised red/yellow bucket in the report '
                             '(hidden by default; always present in --json/--md)')
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        print(f"\n[!] File not found: {args.file}")
        sys.exit(1)

    print(f"\n[*] Parsing {args.file} ...")

    # Read raw for OS detection
    try:
        with open(args.file, 'rb') as f:
            bom = f.read(4)
        enc = 'utf-16' if bom[:2] in (b'\xff\xfe', b'\xfe\xff') else \
              'utf-8-sig' if bom[:3] == b'\xef\xbb\xbf' else 'utf-8'
        with open(args.file, 'r', encoding=enc, errors='replace') as f:
            raw_sample = f.read(60000)
    except Exception as e:
        print(f"[!] Error reading file: {e}")
        sys.exit(1)

    if args.windows:
        os_mode = 'windows'
    elif args.linux:
        os_mode = 'linux'
    else:
        os_mode = detect_os(raw_sample)
        print(f"[*] Auto-detected: {os_mode.upper()} — use --windows or --linux to override")

    findings_raw, ansi_mode = parse_file(args.file, os_mode)

    if not findings_raw:
        print("[*] No findings matched.")
        print("[*] If this seems wrong, try forcing mode with --windows or --linux")
        sys.exit(0)

    findings = deduplicate(findings_raw)

    if not args.quiet:
        render(findings, args.file, ansi_mode, os_mode,
               show_uncategorised=args.show_uncategorised)

    if args.json is not None:
        out = args.file + '.peaseater.json' if args.json == 'AUTO' else args.json
        write_json(findings, args.file, ansi_mode, os_mode, out)

    if args.md is not None:
        out = args.file + '.peaseater.md' if args.md == 'AUTO' else args.md
        write_markdown(findings, args.file, ansi_mode, os_mode, out)

if __name__ == '__main__':
    main()
