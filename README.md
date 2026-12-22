# AegisGuard — Unified Consumer AV & Huntress-Style Endpoint Defense for Windows

**AegisGuard** is a native **C# / .NET 8 WPF** Windows desktop security suite and system tray agent that unifies an **Avast-style consumer protection dashboard** with **Huntress-style EDR threat hunting and defense**—with zero ads, zero upsells, and zero cloud telemetry.

---

## Security Modules Included

### 1. Status Hub & Avast-Style Smart Scan
- Live **0–100 Endpoint Security Score** and color-coded protection status (`Protected`, `Attention Needed`, `Critical`).
- One-click **5-Stage Smart Scan** auditing Managed Defender & Firewall, Persistent Footholds, Ransomware Canaries, DNS Web Shield, and outdated software (`winget`).
- Actionable priority recommendations and one-click baseline hardening.

### 2. Persistent Footholds Hunter (Huntress EDR)
- Enumerates Windows persistence mechanisms:
  - **Registry Run & RunOnce** (`HKCU`, `HKLM`, `WOW6432Node`)
  - **Scheduled Tasks** (active non-core tasks)
  - **Auto-start Windows Services**
  - **WMI Permanent Event Subscriptions** (`root\subscription:CommandLineEventConsumer`)
  - **Startup Folders** (User & All Users)
  - **Winlogon** (`Shell` & `Userinit` hijack inspection)
- Verifies Authenticode digital signatures & SHA-256 hashes and scores risk using Huntress-inspired heuristics:
  - Encoded / hidden / download-cradle PowerShell (`-enc`, `-w hidden`, `IEX`, `DownloadString`)
  - High-risk Living-off-the-Land binaries (`mshta`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `wscript`)
  - Execution from user-writable staging directories (`%TEMP%`, `\Users\Public\`, `\ProgramData\`, `\Downloads\`)
  - Double-extension masquerading (e.g., `.pdf.exe`)
  - **Trusted Baseline Snapshots** so newly added persistence items are flagged as `NEW`
- **One-Click Quarantine / Remediation**: Saves a full JSON backup to `%LocalAppData%\AegisGuard\Quarantine\` before disabling/removing the foothold.

### 3. Ransomware Canary Traps (Huntress Defense)
- Deploys hidden decoy files into `Documents`, `Desktop`, `Pictures`, and `Downloads` with recorded SHA-256 hashes.
- Watches every canary directory in real time via `FileSystemWatcher` (`Changed`, `Deleted`, `Renamed`).
- Any unauthorized encryption, modification, rename, or deletion triggers:
  - An immediate **Critical Alert** + Windows System Tray balloon alarm
  - A snapshot of recently launched non-system processes
- Includes **Simulate Trip (Test)** for safe end-to-end alert testing and an **Emergency Host Network Isolation** toggle (switches Windows Firewall default outbound action to `Block` / restores `Allow`).

### 4. Managed Microsoft Defender & Hardening Center
- Live Microsoft Defender & Windows Firewall telemetry (Real-Time Protection, signature version, Tamper Protection, Firewall profiles, recent threat detections).
- Triggers **Quick Scan**, **Full Scan**, and **Threat Definition Updates**.
- One-click **Apply Huntress Baseline Hardening** & individual toggles for:
  - Potentially Unwanted App (**PUA**) Blocking
  - **Controlled Folder Access** (ransomware folder shield)
  - Exploit Guard **Network Protection**
  - Cloud-Delivered **MAPS** Threat Intelligence
  - All Windows Firewall Profiles (Domain, Private, Public)

### 5. Web, Phishing & Wi-Fi Shield (Avast Utilities)
- **DNS Web & Phishing Shield**: One-click activation of threat-blocking DNS with Windows 11 DNS-over-HTTPS (DoH) auto-upgrade:
  - **Cloudflare Malware Shield** (`1.1.1.2` / `1.0.0.2`)
  - **Quad9 Threat Blocking** (`9.9.9.9` / `149.112.112.112`)
  - **Cloudflare Family Shield** (`1.1.1.3` / `1.0.0.3`)
  - **ISP / Router Automatic (DHCP)** revert option
- **Wi-Fi / Home Network Inspector**: Discovers connected LAN devices via ARP + reverse DNS and audits your gateway/router for risky open ports (`23 Telnet`, `445 SMB`, `3389 RDP`, `21 FTP`, `1900 UPnP`, `80/8080 HTTP`, `22 SSH`).

### 6. Software Patch Updater & Incident Reports
- **Winget Software Updater**: Detects outdated apps (`winget upgrade`) and applies silent single-app or bulk patches.
- **Endpoint Incident Timeline**: Persisted locally in `%LocalAppData%\AegisGuard\incidents.json`.
- **One-Click Report Export**: Generates standalone **HTML Security Reports** and **JSON Incident Bundles**.
- **System Tray Agent**: Minimizes cleanly to the Windows notification area with a live green/amber/red shield icon and quick-action menu.

---

## Project Structure

```text
AegisGuard/
├── AegisGuard.sln
├── src/
│   ├── AegisGuard.Core/          # Cross-platform .NET 8 security engines, analyzers & models
│   └── AegisGuard.App/           # Windows .NET 8 WPF desktop UI & System Tray agent
├── tests/
│   └── AegisGuard.Core.Tests/    # xUnit test suite
└── scripts/
    └── build-windows.ps1         # Single-file win-x64 publish script
```

## Building & Running on Windows 10/11

### Prerequisites
- Windows 10 (1903+) or Windows 11
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### Run in Development
```powershell
dotnet run --project src\AegisGuard.App\AegisGuard.App.csproj
```

### Publish Standalone Single-File `AegisGuard.exe`
```powershell
# Framework-dependent (~small exe, requires .NET 8 Desktop Runtime on target PC)
.\scripts\build-windows.ps1

# Self-contained (zero prerequisites on target Windows PC)
.\scripts\build-windows.ps1 -SelfContained
```

> **Administrator Privileges:** AegisGuard launches as a standard user for daily monitoring and Smart Scans. Privileged actions (Managed Defender hardening, DNS changes, host isolation, and HKLM/Service foothold remediation) automatically prompt you to elevate via UAC using the built-in **Restart as Administrator** button.

## Honest Scope Note
Unlike commercial Avast (which ships an EV code-signed Windows kernel minifilter driver) or commercial Huntress (which pairs its agent with a 24/7 human SOC team), AegisGuard achieves strong real-world protection natively by orchestrating **Microsoft Defender's kernel engine**, **Windows Firewall**, **DNS-over-HTTPS**, **Winget**, and **real-time user-mode foothold & canary defense** locally on your machine.
