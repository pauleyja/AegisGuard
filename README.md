# ReconDefender — Autonomous Antivirus, Behavioral EDR, Privacy Shield & System Tune-Up

**ReconDefender** is a native **C# / .NET 8 WPF** Windows desktop security suite and system tray agent built with **zero ads**, **zero upsells**, and **zero cloud telemetry**.

## Core Protection & Performance Modules

1. **Protection Hub & 7-Stage Smart Scan** — Live 0–100 Endpoint Security Score, unified scan across every defense & optimization pillar, and prioritized hardening recommendations.
2. **ReconCore Autonomous Antivirus & AES-256 Quarantine Vault** — Independent local malware scanner featuring SHA-256 signature matching, script/ransomware heuristics, PE header masquerade detection, Shannon entropy analysis, a real-time `FileSystemWatcher` file guard, safe EICAR verification test, and an AES-256-GCM encrypted Quarantine Vault with Restore & Permanent Delete.
3. **Behavioral Process Guard & System Rollback** — Inspects running process command lines for shadow-copy wiping, system binary masquerading, and script abuse; audits active TCP connections; offers one-click process containment and Windows System Rollback Checkpoint creation.
4. **Persistence Hunter** — Audits Registry Run/RunOnce keys, Scheduled Tasks, Auto-start Services, WMI Subscriptions, Startup Folders, and Winlogon keys with Authenticode signature checks, Trusted Baseline drift detection, and one-click quarantine.
5. **Ransomware Canary Traps & Host Isolation** — Places hidden SHA-256 verified decoy files in user folders watched in real time, fires instant critical tray alarms on unauthorized edits/renames/deletions, and includes Emergency Host Network Isolation.
6. **Privacy & System Hosts Immunization** — Reversible OS hosts file immunization blocking 45+ tracking, malvertising, adware, and cryptomining domains, plus OS privacy hardening (Advertising ID & diagnostic ad prompt suppression).
7. **System Tune-Up, Startup Optimizer & 3-Pass File Shredder** — Disk usage health bars, 1-click Temp & Browser Cache cleaner, reversible Startup Speed Manager, and a 3-pass cryptographic file shredder.
8. **Web DNS Shield, Wi-Fi Inspector, Offline Password Vault & Patch Updater** — Malware-blocking DNS with DoH auto-upgrade (`1.1.1.2` / `9.9.9.9` / `1.1.1.3`), LAN & Router port exposure audit, offline AES-256-GCM + PBKDF2-SHA256 Password Vault & generator, silent `winget` software patcher, and standalone HTML/JSON security report export.

## Building & Downloading
- **Prebuilt Windows Releases:** Download `ReconDefender-Setup-<ver>-x64.msi` or standalone `ReconDefender-<ver>-win-x64.exe` from the repository **Releases** page.
- **Build locally on Windows:**
  ```powershell
  .\scripts\build-msi.ps1 -Version 2.0.0
  ```

> **Windows Security Center Note:** ReconCore operates as an independent user-mode real-time scanner, heuristic engine, behavioral monitor, and encrypted quarantine vault without requiring Microsoft Defender for its scans. Note that formally registering a third-party AV in Windows Security Center (`ROOT\SecurityCenter2`) to replace Windows' built-in kernel AV service requires a private Microsoft Virus Initiative (MVI) agreement and EV-signed ELAM kernel driver.
