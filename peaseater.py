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

# ─────────────────────────────────────────────
# OS AUTO-DETECTION
# ─────────────────────────────────────────────
def detect_os(raw):
    """Detect WinPEAS vs LinPEAS based on content fingerprints."""
    clean = strip_ansi(raw[:8000])  # only check top of file
    win_signals = [
        r'WinPEAS',
        r'winpeass?\.exe',
        r'WINLPE-',
        r'T%P%P%.*c%',
        r'SeBackupPrivilege',
        r'ConsentPromptBehaviorAdmin',
        r'INLANEFREIGHT',
    ]
    lin_signals = [
        r'LinPEAS',
        r'linpeas\.sh',
        r'uid=\d+\(\w+\)',
        r'cap_setuid',
        r'PermitRootLogin',
        r'/etc/passwd',
        r'Linux version \d+\.\d+',
    ]
    win_score = sum(1 for p in win_signals if re.search(p, clean, re.IGNORECASE))
    lin_score = sum(1 for p in lin_signals if re.search(p, clean, re.IGNORECASE))
    return 'windows' if win_score >= lin_score else 'linux'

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
        "category": "UNCATEGORISED RED (PEAS flagged, no rule matched)",
        "severity": "MEDIUM",
        "patterns": [],
        "note": "PEAS painted these red/yellow but no rule matched — review for findings the ruleset misses",
        "section_dedup": True,
    }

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
        # survived noise filtering, but no rule claimed it. Surface it.
        if not matched and ansi_mode == 'ANSI' and colour_check(line):
            findings.append(Finding(RED_BUCKET, line, current_section, context_block))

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
}

SEV_RANK = {'CRITICAL': 3, 'HIGH': 2, 'MEDIUM': 1}

def max_severity(findings_list):
    """Return the highest severity present in a list of findings."""
    return max(findings_list, key=lambda f: SEV_RANK.get(f.severity, 0)).severity

def sev_tag(severity):
    col = SEV_COLOUR.get(severity, C.RESET)
    pad = ' ' * max(0, 8 - len(severity))
    return f"{col}[{severity}]{pad}{C.RESET}"

def render(findings, filepath, ansi_mode, os_mode):
    W        = 68
    filename = os.path.basename(filepath)
    crit     = sum(1 for f in findings if f.severity == 'CRITICAL')
    high     = sum(1 for f in findings if f.severity == 'HIGH')
    med      = sum(1 for f in findings if f.severity == 'MEDIUM')
    total    = len(findings)
    os_label = 'Windows (WinPEAS)' if os_mode == 'windows' else 'Linux (LinPEAS)'

    print()
    print(C.BOLD + C.WHITE + '=' * W + C.RESET)
    print(C.BOLD + C.WHITE + '  PEASEATER  --  PEAS Output Analyser'.center(W) + C.RESET)
    print(C.DIM  + '-' * W + C.RESET)
    print(f"  File    : {filename}")
    print(f"  OS      : {os_label}")
    print(f"  Capture : {ansi_mode}")
    print(f"  Unique  : {total} findings  |  "
          f"{C.RED+C.BOLD}CRITICAL: {crit}{C.RESET}  "
          f"{C.YELLOW+C.BOLD}HIGH: {high}{C.RESET}  "
          f"{C.CYAN}MEDIUM: {med}{C.RESET}")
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

        for f in cat_findings:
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
            raw_sample = f.read(8000)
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
        render(findings, args.file, ansi_mode, os_mode)

    if args.json is not None:
        out = args.file + '.peaseater.json' if args.json == 'AUTO' else args.json
        write_json(findings, args.file, ansi_mode, os_mode, out)

    if args.md is not None:
        out = args.file + '.peaseater.md' if args.md == 'AUTO' else args.md
        write_markdown(findings, args.file, ansi_mode, os_mode, out)

if __name__ == '__main__':
    main()
