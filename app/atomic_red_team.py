"""
Gideão Alto Test — Atomic Red Team Engine
Executes MITRE ATT&CK-mapped atomic tests for security control validation.
Tests run without admin privileges using Python, PowerShell, and network tools.
"""
from __future__ import annotations
import asyncio
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass
class AtomicTest:
    test_id: str
    technique_id: str
    technique_name: str
    tactic: str
    name: str
    description: str
    platforms: list[str]
    executor: str  # python, powershell, cmd, nmap
    command: str
    cleanup: str = ""
    args: dict = field(default_factory=dict)
    prereqs: list[str] = field(default_factory=list)
    elevation_required: bool = False
    timeout_seconds: int = 60
    detection_expected: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class TestResult:
    test_id: str
    technique_id: str
    status: str  # success, failed, blocked, timeout, skipped
    started_at: str = ""
    completed_at: str = ""
    duration_ms: int = 0
    output: str = ""
    exit_code: int = -1
    detected: bool = False
    detection_detail: str = ""
    error: str = ""


ATOMIC_CATALOG: list[AtomicTest] = [
    # ── T1018 Remote System Discovery ────────────────────────────────
    AtomicTest(
        test_id="T1018-001",
        technique_id="T1018",
        technique_name="Remote System Discovery",
        tactic="Discovery",
        name="Net group Domain Computers",
        description="Enumerate domain computers using net group command.",
        platforms=["windows"],
        executor="cmd",
        command='net group "Domain Computers" /domain',
        detection_expected="Sysmon Event ID 1 (Process Create) with net.exe",
        tags=["ad", "recon"],
    ),
    AtomicTest(
        test_id="T1018-002",
        technique_id="T1018",
        technique_name="Remote System Discovery",
        tactic="Discovery",
        name="Ping sweep subnet",
        description="Discover live hosts via ICMP ping sweep on the target subnet.",
        platforms=["windows", "linux"],
        executor="python",
        command="""
import socket, struct, subprocess, sys
subnet = '{subnet}'
parts = subnet.rsplit('.', 1)
base = parts[0]
alive = []
for i in range(1, 255):
    ip = f'{base}.{i}'
    try:
        r = subprocess.run(['ping', '-n', '1', '-w', '500', ip],
                           capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            alive.append(ip)
            print(f'[ALIVE] {ip}')
    except Exception:
        pass
print(f'\\n[RESULT] {len(alive)} hosts alive in {subnet}')
""",
        args={"subnet": "10.252.0.0/24"},
        timeout_seconds=300,
        detection_expected="High volume of ICMP requests from single source",
        tags=["network", "recon"],
    ),
    AtomicTest(
        test_id="T1018-003",
        technique_id="T1018",
        technique_name="Remote System Discovery",
        tactic="Discovery",
        name="ARP cache enumeration",
        description="List known hosts from the ARP cache.",
        platforms=["windows"],
        executor="cmd",
        command="arp -a",
        detection_expected="Sysmon Event ID 1 with arp.exe",
        tags=["network", "recon"],
    ),

    # ── T1046 Network Service Scanning ───────────────────────────────
    AtomicTest(
        test_id="T1046-001",
        technique_id="T1046",
        technique_name="Network Service Discovery",
        tactic="Discovery",
        name="Nmap top-ports scan",
        description="Scan top 100 TCP ports on a target host using Nmap.",
        platforms=["windows", "linux"],
        executor="nmap",
        command='"{nmap_path}" -sT --top-ports 100 --defeat-rst-ratelimit -T4 {target}',
        args={"target": "10.252.0.12", "nmap_path": r"C:\Program Files (x86)\Nmap\nmap.exe"},
        timeout_seconds=120,
        detection_expected="IDS alert for port scanning activity",
        tags=["network", "scan"],
    ),
    AtomicTest(
        test_id="T1046-002",
        technique_id="T1046",
        technique_name="Network Service Discovery",
        tactic="Discovery",
        name="Python TCP port scan",
        description="Scan common ports using raw Python sockets (no Nmap needed).",
        platforms=["windows", "linux"],
        executor="python",
        command="""
import socket
target = '{target}'
ports = [21,22,23,25,53,80,88,110,135,139,143,389,443,445,
         636,993,995,1433,1521,3306,3389,5432,5900,8080,8443,8888,9200]
open_ports = []
for p in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        if s.connect_ex((target, p)) == 0:
            open_ports.append(p)
            print(f'[OPEN] {target}:{p}')
    except Exception:
        pass
    finally:
        s.close()
print(f'\\n[RESULT] {len(open_ports)} open ports on {target}')
""",
        args={"target": "10.252.0.12"},
        timeout_seconds=90,
        detection_expected="Firewall log entries for connection attempts",
        tags=["network", "scan"],
    ),
    AtomicTest(
        test_id="T1046-003",
        technique_id="T1046",
        technique_name="Network Service Discovery",
        tactic="Discovery",
        name="SMB service detection",
        description="Check if SMB (445) is open and attempt null session.",
        platforms=["windows"],
        executor="cmd",
        command='net view \\\\{target} 2>&1 & net use \\\\{target}\\IPC$ "" /user:"" 2>&1',
        args={"target": "10.252.0.12"},
        timeout_seconds=30,
        detection_expected="Windows Security Event 4625 (failed logon), Sysmon net.exe",
        tags=["network", "smb"],
    ),

    # ── T1082 System Information Discovery ───────────────────────────
    AtomicTest(
        test_id="T1082-001",
        technique_id="T1082",
        technique_name="System Information Discovery",
        tactic="Discovery",
        name="Systeminfo enumeration",
        description="Collect OS version, hotfixes, and hardware via systeminfo.",
        platforms=["windows"],
        executor="cmd",
        command="systeminfo",
        timeout_seconds=30,
        detection_expected="Sysmon Event ID 1 with systeminfo.exe",
        tags=["local", "recon"],
    ),
    AtomicTest(
        test_id="T1082-002",
        technique_id="T1082",
        technique_name="System Information Discovery",
        tactic="Discovery",
        name="WMI system info query",
        description="Query system information via WMI.",
        platforms=["windows"],
        executor="powershell",
        command="Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime | Format-List; Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,Manufacturer,Model,TotalPhysicalMemory | Format-List",
        detection_expected="Sysmon Event ID 1 with wmiprvse.exe, Event 19/20 WMI",
        tags=["local", "wmi"],
    ),

    # ── T1087 Account Discovery ──────────────────────────────────────
    AtomicTest(
        test_id="T1087-001",
        technique_id="T1087",
        technique_name="Account Discovery",
        tactic="Discovery",
        name="Net user domain enumeration",
        description="Enumerate all domain user accounts.",
        platforms=["windows"],
        executor="cmd",
        command="net user /domain",
        detection_expected="Windows Security Event 4661, Sysmon net.exe",
        tags=["ad", "recon"],
    ),
    AtomicTest(
        test_id="T1087-002",
        technique_id="T1087",
        technique_name="Account Discovery",
        tactic="Discovery",
        name="Net localgroup Administrators",
        description="Enumerate members of the local Administrators group.",
        platforms=["windows"],
        executor="cmd",
        command="net localgroup Administrators",
        detection_expected="Sysmon Event ID 1 with net.exe",
        tags=["local", "privesc"],
    ),
    AtomicTest(
        test_id="T1087-003",
        technique_id="T1087",
        technique_name="Account Discovery",
        tactic="Discovery",
        name="Domain admins enumeration",
        description="Enumerate members of Domain Admins group.",
        platforms=["windows"],
        executor="cmd",
        command='net group "Domain Admins" /domain',
        detection_expected="Windows Security Event 4661, LDAP query logged",
        tags=["ad", "recon"],
    ),

    # ── T1069 Permission Groups Discovery ────────────────────────────
    AtomicTest(
        test_id="T1069-001",
        technique_id="T1069",
        technique_name="Permission Groups Discovery",
        tactic="Discovery",
        name="Domain groups enumeration",
        description="List all domain security groups.",
        platforms=["windows"],
        executor="cmd",
        command="net group /domain",
        detection_expected="LDAP queries for group objects",
        tags=["ad", "recon"],
    ),
    AtomicTest(
        test_id="T1069-002",
        technique_id="T1069",
        technique_name="Permission Groups Discovery",
        tactic="Discovery",
        name="Whoami group membership",
        description="Show current user group memberships and privilege info.",
        platforms=["windows"],
        executor="cmd",
        command="whoami /all",
        detection_expected="Sysmon Event ID 1 with whoami.exe",
        tags=["local", "recon"],
    ),

    # ── T1201 Password Policy Discovery ──────────────────────────────
    AtomicTest(
        test_id="T1201-001",
        technique_id="T1201",
        technique_name="Password Policy Discovery",
        tactic="Discovery",
        name="Net accounts domain policy",
        description="Retrieve domain password policy (length, lockout, age).",
        platforms=["windows"],
        executor="cmd",
        command="net accounts /domain",
        detection_expected="LDAP query for domain policy attributes",
        tags=["ad", "recon"],
    ),

    # ── T1135 Network Share Discovery ────────────────────────────────
    AtomicTest(
        test_id="T1135-001",
        technique_id="T1135",
        technique_name="Network Share Discovery",
        tactic="Discovery",
        name="Net share local enumeration",
        description="List local network shares.",
        platforms=["windows"],
        executor="cmd",
        command="net share",
        detection_expected="Sysmon Event ID 1 with net.exe",
        tags=["local", "recon"],
    ),
    AtomicTest(
        test_id="T1135-002",
        technique_id="T1135",
        technique_name="Network Share Discovery",
        tactic="Discovery",
        name="Remote share enumeration",
        description="Enumerate shares on a remote server via net view.",
        platforms=["windows"],
        executor="cmd",
        command="net view \\\\{target} /all 2>&1",
        args={"target": "10.252.0.12"},
        timeout_seconds=15,
        detection_expected="Windows Security Event 5140 (share access)",
        tags=["network", "smb"],
    ),

    # ── T1482 Domain Trust Discovery ─────────────────────────────────
    AtomicTest(
        test_id="T1482-001",
        technique_id="T1482",
        technique_name="Domain Trust Discovery",
        tactic="Discovery",
        name="Nltest domain trusts",
        description="Enumerate domain trust relationships using nltest.",
        platforms=["windows"],
        executor="cmd",
        command="nltest /domain_trusts /all_trusts",
        detection_expected="Sysmon Event ID 1 with nltest.exe",
        tags=["ad", "recon"],
    ),

    # ── T1518 Software Discovery ─────────────────────────────────────
    AtomicTest(
        test_id="T1518-001",
        technique_id="T1518",
        technique_name="Software Discovery",
        tactic="Discovery",
        name="Installed software via registry",
        description="Query installed software from Windows registry.",
        platforms=["windows"],
        executor="powershell",
        command="Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | Where-Object { $_.DisplayName } | Sort-Object DisplayName | Format-Table -AutoSize",
        detection_expected="Registry access logged by Sysmon Event ID 1/13",
        tags=["local", "recon"],
    ),
    AtomicTest(
        test_id="T1518-002",
        technique_id="T1518",
        technique_name="Software Discovery",
        tactic="Discovery",
        name="Security software discovery",
        description="Identify security products (AV, EDR, SIEM agents) installed.",
        platforms=["windows"],
        executor="powershell",
        command="""
$prods = @('defender','crowdstrike','falcon','sentinel','carbon','cylance',
           'symantec','mcafee','kaspersky','sophos','eset','trend','wazuh',
           'splunk','elastic','osquery','sysmon','qualys','rapid7','tenable')
$svc = Get-Service | Where-Object { $n=$_.Name.ToLower(); ($prods | Where-Object { $n -like "*$_*" }).Count -gt 0 } | Select-Object Name,Status,DisplayName
$proc = Get-Process | Where-Object { $n=$_.Name.ToLower(); ($prods | Where-Object { $n -like "*$_*" }).Count -gt 0 } | Select-Object Name,Id,Path -Unique
Write-Host '=== Security Services ===' -ForegroundColor Cyan
$svc | Format-Table -AutoSize
Write-Host '=== Security Processes ===' -ForegroundColor Cyan
$proc | Format-Table -AutoSize
""",
        detection_expected="Process enumeration via Get-Process",
        tags=["local", "defense_evasion"],
    ),

    # ── T1057 Process Discovery ──────────────────────────────────────
    AtomicTest(
        test_id="T1057-001",
        technique_id="T1057",
        technique_name="Process Discovery",
        tactic="Discovery",
        name="Tasklist process enumeration",
        description="List all running processes with tasklist.",
        platforms=["windows"],
        executor="cmd",
        command="tasklist /v /fo csv",
        detection_expected="Sysmon Event ID 1 with tasklist.exe",
        tags=["local", "recon"],
    ),

    # ── T1083 File and Directory Discovery ───────────────────────────
    AtomicTest(
        test_id="T1083-001",
        technique_id="T1083",
        technique_name="File and Directory Discovery",
        tactic="Discovery",
        name="Sensitive file search",
        description="Search for files containing passwords, keys, or credentials.",
        platforms=["windows"],
        executor="cmd",
        command='dir /s /b C:\\Users\\%USERNAME%\\*.kdbx C:\\Users\\%USERNAME%\\*.pem C:\\Users\\%USERNAME%\\*.key C:\\Users\\%USERNAME%\\*.pfx C:\\Users\\%USERNAME%\\*.p12 C:\\Users\\%USERNAME%\\.ssh\\* C:\\Users\\%USERNAME%\\.aws\\* 2>nul',
        timeout_seconds=30,
        detection_expected="File system audit events, EDR file access monitoring",
        tags=["local", "credential_access"],
    ),
    AtomicTest(
        test_id="T1083-002",
        technique_id="T1083",
        technique_name="File and Directory Discovery",
        tactic="Discovery",
        name="Config file enumeration",
        description="Search for configuration files that may contain credentials.",
        platforms=["windows"],
        executor="powershell",
        command="""
$patterns = @('web.config','appsettings.json','.env','wp-config.php',
              'database.yml','settings.py','config.php','.htpasswd')
$found = @()
foreach ($p in $patterns) {
    $files = Get-ChildItem -Path C:\\Users\\$env:USERNAME -Recurse -Filter $p -ErrorAction SilentlyContinue -Depth 5
    foreach ($f in $files) { $found += $f.FullName }
}
if ($found.Count -gt 0) {
    Write-Host "[FOUND] $($found.Count) config files:" -ForegroundColor Yellow
    $found | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host "[CLEAN] No common config files found"
}
""",
        detection_expected="File access events, recursive directory listing",
        tags=["local", "credential_access"],
    ),

    # ── T1059 Command and Scripting Interpreter ──────────────────────
    AtomicTest(
        test_id="T1059-001",
        technique_id="T1059.001",
        technique_name="PowerShell",
        tactic="Execution",
        name="PowerShell execution policy check",
        description="Verify PowerShell execution policy and test script execution.",
        platforms=["windows"],
        executor="powershell",
        command="Write-Host '[INFO] Execution Policy:' (Get-ExecutionPolicy); Write-Host '[INFO] PS Version:' $PSVersionTable.PSVersion; Write-Host '[INFO] Language Mode:' $ExecutionContext.SessionState.LanguageMode; Write-Host '[INFO] AMSI:'; [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils') | Select-Object -Property Name",
        detection_expected="ScriptBlock logging (Event 4104), AMSI scan",
        tags=["local", "execution"],
    ),
    AtomicTest(
        test_id="T1059-002",
        technique_id="T1059.001",
        technique_name="PowerShell",
        tactic="Execution",
        name="Encoded command execution",
        description="Execute a base64-encoded PowerShell command (benign payload).",
        platforms=["windows"],
        executor="powershell",
        command='$cmd = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Host \'[ART] Atomic Red Team test executed successfully\' -ForegroundColor Green; Get-Date")); powershell.exe -EncodedCommand $cmd',
        detection_expected="Sysmon Event ID 1 with -EncodedCommand flag, Event 4104",
        tags=["local", "execution", "evasion"],
    ),

    # ── T1105 Ingress Tool Transfer ──────────────────────────────────
    AtomicTest(
        test_id="T1105-001",
        technique_id="T1105",
        technique_name="Ingress Tool Transfer",
        tactic="Command and Control",
        name="Certutil download simulation",
        description="Test certutil download capability (downloads a benign test file).",
        platforms=["windows"],
        executor="cmd",
        command='certutil -urlcache -split -f "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/LICENSE.txt" %TEMP%\\art_test_download.txt && type %TEMP%\\art_test_download.txt | find /c /v "" && del %TEMP%\\art_test_download.txt',
        timeout_seconds=30,
        detection_expected="Sysmon Event ID 1 with certutil.exe -urlcache, proxy log",
        tags=["network", "c2"],
    ),
    AtomicTest(
        test_id="T1105-002",
        technique_id="T1105",
        technique_name="Ingress Tool Transfer",
        tactic="Command and Control",
        name="PowerShell web request",
        description="Test file download via PowerShell Invoke-WebRequest.",
        platforms=["windows"],
        executor="powershell",
        command="try { $r = Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/LICENSE.txt' -UseBasicParsing -TimeoutSec 10; Write-Host \"[DOWNLOADED] $($r.Content.Length) bytes\"; Write-Host '[STATUS]' $r.StatusCode } catch { Write-Host '[BLOCKED]' $_.Exception.Message }",
        timeout_seconds=15,
        detection_expected="Sysmon Event ID 1 with powershell.exe, Event 4104, proxy log",
        tags=["network", "c2"],
    ),

    # ── T1562 Impair Defenses ────────────────────────────────────────
    AtomicTest(
        test_id="T1562-001",
        technique_id="T1562.001",
        technique_name="Disable or Modify Tools",
        tactic="Defense Evasion",
        name="Defender status check",
        description="Check Windows Defender status and configuration (read-only).",
        platforms=["windows"],
        executor="powershell",
        command="""
$status = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($status) {
    Write-Host '=== Defender Status ===' -ForegroundColor Cyan
    Write-Host "RealTimeProtection: $($status.RealTimeProtectionEnabled)"
    Write-Host "AntivirusEnabled: $($status.AntivirusEnabled)"
    Write-Host "BehaviorMonitor: $($status.BehaviorMonitorEnabled)"
    Write-Host "IoavProtection: $($status.IoavProtectionEnabled)"
    Write-Host "NISEnabled: $($status.NISEnabled)"
    Write-Host "SignatureVersion: $($status.AntivirusSignatureVersion)"
    Write-Host "LastQuickScan: $($status.QuickScanEndTime)"
    $excl = Get-MpPreference -ErrorAction SilentlyContinue
    if ($excl.ExclusionPath) { Write-Host "ExclusionPaths: $($excl.ExclusionPath -join ', ')" }
    if ($excl.ExclusionProcess) { Write-Host "ExclusionProcess: $($excl.ExclusionProcess -join ', ')" }
} else { Write-Host '[ERROR] Cannot query Defender status' }
""",
        detection_expected="WMI query to Defender, Event 5001-5008",
        tags=["local", "defense_evasion"],
    ),
    AtomicTest(
        test_id="T1562-002",
        technique_id="T1562.004",
        technique_name="Disable or Modify System Firewall",
        tactic="Defense Evasion",
        name="Firewall status query",
        description="Check Windows Firewall profile status (read-only, no modification).",
        platforms=["windows"],
        executor="powershell",
        command="Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogFileName | Format-Table -AutoSize",
        detection_expected="Sysmon Event ID 1 with Get-NetFirewallProfile",
        tags=["local", "defense_evasion"],
    ),

    # ── T1016 System Network Configuration Discovery ─────────────────
    AtomicTest(
        test_id="T1016-001",
        technique_id="T1016",
        technique_name="System Network Configuration Discovery",
        tactic="Discovery",
        name="Network configuration dump",
        description="Enumerate all network adapters, IPs, DNS, and routes.",
        platforms=["windows"],
        executor="cmd",
        command="ipconfig /all & route print & netstat -rn",
        detection_expected="Sysmon Event ID 1 with ipconfig.exe, route.exe",
        tags=["local", "recon"],
    ),
    AtomicTest(
        test_id="T1016-002",
        technique_id="T1016",
        technique_name="System Network Configuration Discovery",
        tactic="Discovery",
        name="DNS configuration query",
        description="Query DNS resolver configuration and test resolution.",
        platforms=["windows"],
        executor="cmd",
        command="nslookup securityfirst.sf1.online & nslookup -type=SRV _ldap._tcp.securityfirst.sf1.online & nslookup -type=SRV _kerberos._tcp.securityfirst.sf1.online",
        detection_expected="DNS queries for SRV records (domain enum indicator)",
        tags=["network", "recon", "ad"],
    ),

    # ── T1049 System Network Connections Discovery ───────────────────
    AtomicTest(
        test_id="T1049-001",
        technique_id="T1049",
        technique_name="System Network Connections Discovery",
        tactic="Discovery",
        name="Active connections enumeration",
        description="List all active TCP connections and listening ports.",
        platforms=["windows"],
        executor="cmd",
        command="netstat -ano | findstr ESTABLISHED & echo --- & netstat -ano | findstr LISTEN",
        detection_expected="Sysmon Event ID 1 with netstat.exe",
        tags=["local", "recon"],
    ),

    # ── T1033 System Owner/User Discovery ────────────────────────────
    AtomicTest(
        test_id="T1033-001",
        technique_id="T1033",
        technique_name="System Owner/User Discovery",
        tactic="Discovery",
        name="Current user and session info",
        description="Identify current user, sessions, and logged-on users.",
        platforms=["windows"],
        executor="cmd",
        command="whoami & echo --- & query user 2>nul & echo --- & qwinsta 2>nul",
        detection_expected="Sysmon Event ID 1 with whoami.exe, qwinsta.exe",
        tags=["local", "recon"],
    ),

    # ── T1047 Windows Management Instrumentation ─────────────────────
    AtomicTest(
        test_id="T1047-001",
        technique_id="T1047",
        technique_name="Windows Management Instrumentation",
        tactic="Execution",
        name="WMI remote process listing",
        description="Query running processes on remote host via WMI.",
        platforms=["windows"],
        executor="cmd",
        command='wmic /node:"{target}" process list brief 2>&1 | find /c /v ""',
        args={"target": "10.252.0.12"},
        timeout_seconds=15,
        detection_expected="Windows Event 4648 (explicit creds), WMI activity log",
        tags=["network", "lateral"],
    ),

    # ── T1021 Remote Services ────────────────────────────────────────
    AtomicTest(
        test_id="T1021-001",
        technique_id="T1021.002",
        technique_name="Remote Services: SMB/Windows Admin Shares",
        tactic="Lateral Movement",
        name="Admin share access test",
        description="Test access to remote admin shares (C$, ADMIN$).",
        platforms=["windows"],
        executor="cmd",
        command='dir \\\\{target}\\C$ 2>&1 & dir \\\\{target}\\ADMIN$ 2>&1',
        args={"target": "10.252.0.12"},
        timeout_seconds=15,
        detection_expected="Windows Event 5140, 5145 (share access denied/allowed)",
        tags=["network", "lateral", "smb"],
    ),
    AtomicTest(
        test_id="T1021-002",
        technique_id="T1021.001",
        technique_name="Remote Services: RDP",
        tactic="Lateral Movement",
        name="RDP port availability check",
        description="Check if RDP port 3389 is reachable on target hosts.",
        platforms=["windows", "linux"],
        executor="python",
        command="""
import socket
targets = {targets}
for t in targets:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        r = s.connect_ex((t, 3389))
        status = 'OPEN' if r == 0 else 'CLOSED'
        print(f'[{status}] {t}:3389')
    except Exception as e:
        print(f'[ERROR] {t}:3389 - {e}')
    finally:
        s.close()
""",
        args={"targets": '["10.252.0.12", "10.252.0.26", "10.250.0.2", "10.250.0.32"]'},
        detection_expected="Connection attempts to RDP port logged by firewall/IDS",
        tags=["network", "lateral"],
    ),

    # ── T1053 Scheduled Task ─────────────────────────────────────────
    AtomicTest(
        test_id="T1053-001",
        technique_id="T1053.005",
        technique_name="Scheduled Task/Job",
        tactic="Persistence",
        name="Scheduled task enumeration",
        description="List scheduled tasks to identify persistence mechanisms.",
        platforms=["windows"],
        executor="cmd",
        command='schtasks /query /fo csv /v | findstr /i "running ready"',
        timeout_seconds=30,
        detection_expected="Sysmon Event ID 1 with schtasks.exe",
        tags=["local", "persistence"],
    ),

    # ── T1112 Modify Registry ────────────────────────────────────────
    AtomicTest(
        test_id="T1112-001",
        technique_id="T1112",
        technique_name="Modify Registry",
        tactic="Defense Evasion",
        name="Registry run keys enumeration",
        description="Query common autostart registry keys used for persistence.",
        platforms=["windows"],
        executor="cmd",
        command='reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" 2>nul & reg query "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" 2>nul & reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" 2>nul',
        detection_expected="Sysmon Event ID 1/13 with reg.exe, registry access",
        tags=["local", "persistence"],
    ),

    # ── T1555 Credentials from Password Stores ───────────────────────
    AtomicTest(
        test_id="T1555-001",
        technique_id="T1555.003",
        technique_name="Credentials from Web Browsers",
        tactic="Credential Access",
        name="Browser credential file detection",
        description="Check for browser credential database files (read-only detection).",
        platforms=["windows"],
        executor="python",
        command="""
import os, glob
home = os.path.expanduser('~')
browser_paths = {
    'Chrome': os.path.join(home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Login Data'),
    'Edge': os.path.join(home, 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Default', 'Login Data'),
    'Firefox': os.path.join(home, 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles'),
    'Brave': os.path.join(home, 'AppData', 'Local', 'BraveSoftware', 'Brave-Browser', 'User Data', 'Default', 'Login Data'),
}
for name, path in browser_paths.items():
    exists = os.path.exists(path)
    size = os.path.getsize(path) if exists and os.path.isfile(path) else 0
    status = f'FOUND ({size:,} bytes)' if exists else 'NOT FOUND'
    print(f'[{status}] {name}: {path}')
""",
        detection_expected="File access to browser profile directories",
        tags=["local", "credential_access"],
    ),

    # ── T1003 OS Credential Dumping (detection test) ─────────────────
    AtomicTest(
        test_id="T1003-001",
        technique_id="T1003.001",
        technique_name="LSASS Memory",
        tactic="Credential Access",
        name="LSASS process detection",
        description="Check if LSASS is running and its protection level (no dump).",
        platforms=["windows"],
        executor="powershell",
        command="""
$lsass = Get-Process lsass -ErrorAction SilentlyContinue
if ($lsass) {
    Write-Host "PID: $($lsass.Id)"
    Write-Host "WorkingSet: $([math]::Round($lsass.WorkingSet64/1MB, 2)) MB"
    $ppid = (Get-CimInstance Win32_Process -Filter "ProcessId=$($lsass.Id)").ParentProcessId
    $parent = Get-Process -Id $ppid -ErrorAction SilentlyContinue
    Write-Host "Parent: $($parent.Name) ($ppid)"
    # Check RunAsPPL
    try {
        $ppl = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction Stop
        Write-Host "RunAsPPL: $($ppl.RunAsPPL) (1=protected)"
    } catch { Write-Host 'RunAsPPL: Not configured (vulnerable)' }
    # Check Credential Guard
    try {
        $cg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction Stop
        Write-Host "CredentialGuard: $($cg.SecurityServicesRunning -contains 1)"
    } catch { Write-Host 'CredentialGuard: Cannot query' }
}
""",
        detection_expected="Process query for lsass.exe, registry access to LSA key",
        tags=["local", "credential_access"],
    ),

    # ── T1574 Hijack Execution Flow ──────────────────────────────────
    AtomicTest(
        test_id="T1574-001",
        technique_id="T1574.001",
        technique_name="DLL Search Order Hijacking",
        tactic="Persistence",
        name="DLL search order weakness detection",
        description="Check for writable directories in PATH that could be used for DLL hijacking.",
        platforms=["windows"],
        executor="python",
        command="""
import os, stat
path_dirs = os.environ.get('PATH', '').split(';')
writable = []
for d in path_dirs:
    d = d.strip()
    if not d or not os.path.isdir(d):
        continue
    try:
        test_file = os.path.join(d, '__art_test_write__')
        with open(test_file, 'w') as f:
            f.write('test')
        os.remove(test_file)
        writable.append(d)
        print(f'[WRITABLE] {d}')
    except (PermissionError, OSError):
        pass
print(f'\\n[RESULT] {len(writable)} writable PATH directories (DLL hijack candidates)')
""",
        detection_expected="File creation in system directories, EDR write monitoring",
        tags=["local", "persistence", "privesc"],
    ),

    # ── T1550 Use Alternate Authentication Material ──────────────────
    AtomicTest(
        test_id="T1550-001",
        technique_id="T1550.002",
        technique_name="Pass the Hash",
        tactic="Lateral Movement",
        name="Kerberos ticket cache check",
        description="List cached Kerberos tickets (klist).",
        platforms=["windows"],
        executor="cmd",
        command="klist",
        detection_expected="Sysmon Event ID 1 with klist.exe",
        tags=["ad", "credential_access"],
    ),

    # ── T1007 System Service Discovery ───────────────────────────────
    AtomicTest(
        test_id="T1007-001",
        technique_id="T1007",
        technique_name="System Service Discovery",
        tactic="Discovery",
        name="Service enumeration",
        description="List all services and their status.",
        platforms=["windows"],
        executor="powershell",
        command="Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name,DisplayName,StartType | Sort-Object Name | Format-Table -AutoSize",
        detection_expected="Sysmon Event ID 1 with sc.exe or Get-Service",
        tags=["local", "recon"],
    ),

    # ── T1012 Query Registry ─────────────────────────────────────────
    AtomicTest(
        test_id="T1012-001",
        technique_id="T1012",
        technique_name="Query Registry",
        tactic="Discovery",
        name="Security-relevant registry keys",
        description="Query registry keys related to security configuration.",
        platforms=["windows"],
        executor="cmd",
        command='reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL" /s 2>nul & reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate" 2>nul & reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" 2>nul | findstr /i "EnableLUA ConsentPrompt"',
        detection_expected="Sysmon Event ID 13 registry access",
        tags=["local", "recon", "defense_evasion"],
    ),
]


def get_catalog() -> list[dict]:
    return [asdict(t) for t in ATOMIC_CATALOG]


def get_tests_by_technique(technique_id: str) -> list[dict]:
    return [asdict(t) for t in ATOMIC_CATALOG if t.technique_id.startswith(technique_id)]


def get_tests_by_tactic(tactic: str) -> list[dict]:
    return [asdict(t) for t in ATOMIC_CATALOG if t.tactic.lower() == tactic.lower()]


def get_tests_by_tag(tag: str) -> list[dict]:
    return [asdict(t) for t in ATOMIC_CATALOG if tag in t.tags]


def get_test(test_id: str) -> Optional[dict]:
    for t in ATOMIC_CATALOG:
        if t.test_id == test_id:
            return asdict(t)
    return None


def _resolve_args(command: str, args: dict, overrides: dict) -> str:
    merged = {**args, **overrides}
    for k, v in merged.items():
        command = command.replace(f'{{{k}}}', str(v))
    return command


async def execute_test(test_id: str, arg_overrides: dict | None = None) -> TestResult:
    test = None
    for t in ATOMIC_CATALOG:
        if t.test_id == test_id:
            test = t
            break

    if not test:
        return TestResult(test_id=test_id, technique_id="", status="skipped",
                          error=f"Test {test_id} not found")

    if test.elevation_required:
        return TestResult(test_id=test_id, technique_id=test.technique_id,
                          status="skipped", error="Elevation required")

    result = TestResult(
        test_id=test_id,
        technique_id=test.technique_id,
        status="pending",
        started_at=datetime.now().isoformat(),
    )

    command = _resolve_args(test.command, test.args, arg_overrides or {})
    t0 = time.time()

    try:
        if test.executor == "cmd":
            proc = await asyncio.create_subprocess_shell(
                f'cmd /c "{command}"',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=test.timeout_seconds
                )
                result.output = stdout.decode("utf-8", errors="replace")[:50000]
                result.exit_code = proc.returncode or 0
            except asyncio.TimeoutError:
                proc.kill()
                result.status = "timeout"
                result.error = f"Exceeded {test.timeout_seconds}s"

        elif test.executor == "powershell":
            proc = await asyncio.create_subprocess_exec(
                "powershell.exe", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-Command", command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=test.timeout_seconds
                )
                result.output = stdout.decode("utf-8", errors="replace")[:50000]
                result.exit_code = proc.returncode or 0
            except asyncio.TimeoutError:
                proc.kill()
                result.status = "timeout"
                result.error = f"Exceeded {test.timeout_seconds}s"

        elif test.executor == "python":
            with tempfile.NamedTemporaryFile(mode="w", suffix=".py",
                                             delete=False, encoding="utf-8") as f:
                f.write(command)
                script = f.name
            try:
                proc = await asyncio.create_subprocess_exec(
                    "python", script,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
                try:
                    stdout, _ = await asyncio.wait_for(
                        proc.communicate(), timeout=test.timeout_seconds
                    )
                    result.output = stdout.decode("utf-8", errors="replace")[:50000]
                    result.exit_code = proc.returncode or 0
                except asyncio.TimeoutError:
                    proc.kill()
                    result.status = "timeout"
                    result.error = f"Exceeded {test.timeout_seconds}s"
            finally:
                try:
                    os.unlink(script)
                except OSError:
                    pass

        elif test.executor == "nmap":
            parts = command.split()
            proc = await asyncio.create_subprocess_exec(
                *parts,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(), timeout=test.timeout_seconds
                )
                result.output = stdout.decode("utf-8", errors="replace")[:50000]
                result.exit_code = proc.returncode or 0
            except asyncio.TimeoutError:
                proc.kill()
                result.status = "timeout"
                result.error = f"Exceeded {test.timeout_seconds}s"

        if result.status != "timeout":
            result.status = "success" if result.exit_code == 0 else "failed"

    except PermissionError:
        result.status = "blocked"
        result.error = "Permission denied"
    except FileNotFoundError as e:
        result.status = "failed"
        result.error = f"Executable not found: {e}"
    except Exception as e:
        result.status = "failed"
        result.error = str(e)[:500]

    result.completed_at = datetime.now().isoformat()
    result.duration_ms = int((time.time() - t0) * 1000)

    return result


async def run_campaign(test_ids: list[str], arg_overrides: dict | None = None,
                       max_concurrent: int = 3) -> list[TestResult]:
    sem = asyncio.Semaphore(max_concurrent)

    async def _run(tid: str) -> TestResult:
        async with sem:
            return await execute_test(tid, arg_overrides)

    tasks = [_run(tid) for tid in test_ids]
    return await asyncio.gather(*tasks)


def get_campaign_presets() -> dict[str, list[str]]:
    return {
        "quick_recon": {
            "name": "Reconhecimento Rápido",
            "description": "Coleta rápida de informações do sistema e rede",
            "tests": ["T1082-001", "T1033-001", "T1016-001", "T1049-001",
                       "T1069-002", "T1018-003", "T1135-001"],
            "duration_estimate": "2-3 minutos",
        },
        "ad_enum": {
            "name": "Enumeração Active Directory",
            "description": "Enumera usuários, grupos, políticas e trusts do AD",
            "tests": ["T1087-001", "T1087-003", "T1069-001", "T1201-001",
                       "T1482-001", "T1550-001", "T1016-002"],
            "duration_estimate": "3-5 minutos",
        },
        "network_scan": {
            "name": "Varredura de Rede",
            "description": "Scan de portas, serviços e shares na rede",
            "tests": ["T1046-002", "T1018-002", "T1135-002", "T1021-002",
                       "T1046-003"],
            "duration_estimate": "5-10 minutos",
        },
        "defense_eval": {
            "name": "Avaliação de Defesas",
            "description": "Verifica controles de segurança (AV, firewall, AMSI, PPL)",
            "tests": ["T1562-001", "T1562-002", "T1518-002", "T1003-001",
                       "T1059-001"],
            "duration_estimate": "2-3 minutos",
        },
        "credential_hunt": {
            "name": "Caça a Credenciais",
            "description": "Busca por credenciais expostas, arquivos sensíveis e tickets",
            "tests": ["T1083-001", "T1083-002", "T1555-001", "T1550-001",
                       "T1112-001"],
            "duration_estimate": "2-3 minutos",
        },
        "lateral_check": {
            "name": "Teste de Movimento Lateral",
            "description": "Testa acesso a shares admin, RDP, WMI e SMB remotos",
            "tests": ["T1021-001", "T1021-002", "T1047-001", "T1046-003",
                       "T1135-002"],
            "duration_estimate": "3-5 minutos",
        },
        "full_assessment": {
            "name": "Avaliação Completa",
            "description": "Executa todos os testes disponíveis (reconhecimento + rede + AD + defesas + credenciais)",
            "tests": [t.test_id for t in ATOMIC_CATALOG],
            "duration_estimate": "15-25 minutos",
        },
    }


def get_tactic_summary() -> dict[str, int]:
    summary = {}
    for t in ATOMIC_CATALOG:
        summary[t.tactic] = summary.get(t.tactic, 0) + 1
    return summary


def get_technique_coverage() -> list[dict]:
    techniques = {}
    for t in ATOMIC_CATALOG:
        tid = t.technique_id.split(".")[0]
        if tid not in techniques:
            techniques[tid] = {
                "technique_id": tid,
                "technique_name": t.technique_name,
                "tactic": t.tactic,
                "test_count": 0,
                "tests": [],
            }
        techniques[tid]["test_count"] += 1
        techniques[tid]["tests"].append(t.test_id)
    return list(techniques.values())
