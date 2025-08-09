# Windows Threat Monitor

A PowerShell script for real-time threat monitoring on Windows.

## Features

- Monitors the **Downloads** folder for suspicious file extensions.
- Scans risky files with **Windows Defender** and removes them automatically.
- Detects failed login attempts and **blocks attacker IPs** via Windows Firewall.
- Logs all active **TCP connections** when suspicious activity is detected.
- (Optional) Audits installed browser extensions for **Chrome**, **Edge**, and **Firefox**.

## Usage

1. Run the script with Administrator privileges.
2. The script runs in the background, monitoring downloads and network security.
3. Logs and alerts are stored in the `WALL` folder on your Desktop.

