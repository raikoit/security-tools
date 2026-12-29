# Raiko IT security tools

Small, read-only check scripts for actively exploited vulnerabilities that matter to small and mid-sized businesses,
published by [Raiko IT](https://raikoit.com), a managed IT and cybersecurity provider in Denver, Colorado.

Each tool lives in its own repository and has a plain-English write-up on our [Insights blog](https://raikoit.com/insights/).

| Tool | What it checks | Runs on | Write-up |
|---|---|---|---|
| [CVE-2026-131524-cisco-asa-check](https://github.com/raikoit/CVE-2026-131524-cisco-asa-check) | Cisco ASA / FTD remote-access VPN exposed to CVE-2026-131524 (CVSS 10.0, exploited) | Linux / macOS / WSL (nmap) | [Guide](https://raikoit.com/cisco-asa-ftd-vpn-vulnerability-cve-2026-131524/) |
| [CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) | IIS servers: NemesIIS (CVE-2026-142748) and CVE-2026-105519 fixes, hard-coded machine keys, recently changed web files | Windows (PowerShell) | [Guide](https://raikoit.com/nemesiis-iis-vulnerability-cve-2026-142748/) |
| [CVE-2026-142383-fortiweb-admin-audit](https://github.com/raikoit/CVE-2026-142383-fortiweb-admin-audit) | FortiWeb config backup: backdoor admin accounts from CVE-2026-142383 attacks | Any (Python 3) | [Guide](https://raikoit.com/fortiweb-vulnerability-cve-2026-142383/) |
| [CVE-2026-124096-sharepoint-check](https://github.com/raikoit/CVE-2026-124096-sharepoint-check) | SharePoint Server Subscription Edition: CVE-2026-124096 fix (KB5002953), PSConfig status, 2016/2019 end of support; plus a remote version check | Windows (PowerShell) + any (Python 3) | [Guide](https://raikoit.com/sharepoint-server-vulnerability-cve-2026-124096/) |
| [proxmox-console-cve-2026-157312-check](https://github.com/raikoit/proxmox-console-cve-2026-157312-check) | Proxmox VE: spiceterm/vncterm console flaws (CVE-2026-157312, 157311, 157310, 157313), nodes stuck on the enterprise repo with no updates, who has VM.Console | Proxmox node (bash) | [Guide](https://raikoit.com/proxmox-ve-console-vulnerability-cve-2026-157312/) |
| [cacti-nginx-auth-bypass-check](https://github.com/raikoit/cacti-nginx-auth-bypass-check) | Cacti 1.2.x behind nginx: login bypass GHSA-qpc4-4j9q-wc9g (CVSS 9.8), unsafe PHP blocks, bypass attempts in logs, admin accounts to review | Linux (bash) | [Guide](https://raikoit.com/cacti-nginx-authentication-bypass-ghsa-qpc4-4j9q-wc9g/) |
| [december-2026-windows-patch-check](https://github.com/raikoit/december-2026-windows-patch-check) | December 2026 Windows update (NetBIOS CVE-2026-125554) and SQL Server fixed builds | Windows (PowerShell) | [Guide](https://raikoit.com/windows-netbios-cve-2026-125554-sql-server-cve-2026-133381/) |

## Ground rules

- These scripts **detect**; they don't exploit anything.
- **Only scan systems you own or are authorized to test.**
- Results are a starting point. Always confirm on the device and against the vendor's advisory.

All tools are licensed under the [MIT License](LICENSE). Questions or a false result? Open an issue on the tool's repository.
