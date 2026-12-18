# December 2026 Windows and SQL Server patch check

A read-only PowerShell check for the December 2026 security updates, including the critical
**Windows NetBIOS** flaw **CVE-2026-125554** (code execution over the network, no login needed) and the
**SQL Server** flaw **CVE-2026-133381**.

Plain-English write-up: https://raikoit.com/windows-netbios-cve-2026-125554-sql-server-cve-2026-133381/

## What it checks

- Whether this Windows version still gets security updates
- Whether the December 2026 cumulative update (or a later one) is installed, by KB and by OS build
- A pending restart
- **Every SQL Server instance** on the machine against the December 2026 fixed builds (GDR and CU branches),
  and flags SQL Server 2016 and older as out of support
- Whether NetBIOS over TCP/IP is enabled on each network adapter (information only)

Many small businesses run SQL Server without knowing it: practice-management, accounting and imaging software
often install it in the background.

## Usage

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-December2026Patches.ps1
Invoke-Command -ComputerName pc01,sql01 -FilePath .\Check-December2026Patches.ps1
```

Windows PowerShell 5.1 or PowerShell 7. Reports go to `C:\ProgramData\RaikoIT\scans\`.
Exit codes: `3` ALERT, `1` CHECK, `0` OK.

| SQL Server | GDR fixed build | CU fixed build |
|---|---|---|
| 2017 | 14.0.2160.6 | 14.0.3580.5 |
| 2019 | 15.0.2220.5 | 15.0.4520.7 |
| 2022 | 16.0.1230.4 | 16.0.4335.5 |
| 2025 | 17.0.1165.4 | 17.0.5075.4 |

> These lists come from public reporting. Confirm against Microsoft's Security Update Guide and edit the
> tables at the top of the script if needed. If a result looks wrong, please open an issue.
>
> **Tested** on Windows Server 2025 (Windows PowerShell 5.1); SQL Server version logic tested against
> simulated GDR/CU/out-of-support instances.

**Only run on systems you are authorized to check.** MIT License, provided as-is.
