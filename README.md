# ClipShield-DLP

[![ClipShield-DLP CI](https://github.com/norbertswider/ClipShield-DLP/actions/workflows/ci.yml/badge.svg)](https://github.com/norbertswider/ClipShield-DLP/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE)
![Network](https://img.shields.io/badge/network-0%20requests%20(100%25%20offline)-brightgreen)

**ClipShield-DLP** is a lightweight, **100% offline Windows clipboard DLP (Data Loss Prevention), secret redactor, and SOC IOC defanger** built with native Windows PowerShell and .NET — zero external dependencies, zero browser footprint, and zero disk persistence of sensitive data.

Designed for **SOC Analysts, Incident Responders, IT Support, and Engineers** who copy logs, error traces, or customer tickets and want automatic protection before pasting into external chats, reports, or AI assistants.

---

## Key Capabilities

### 1. Redact Mode (DLP & PII / Secret Protection)
Deterministic, consistent redaction within each clipboard payload:
- **Technical Secrets & Credentials:** PEM private keys (`[PRIVATE_KEY]`), JWTs (`[JWT_TOKEN]`), AWS keys (`[AWS_ACCESS_KEY]`), GitHub & Slack tokens, `Authorization: Bearer` headers, database connection URI credentials (`postgres://[CREDENTIALS]@...`), key-value logins/passwords (`[REDACTED]`), and **Shannon entropy** checks (`[HIGH_ENTROPY_SECRET]`).
- **PII & Organizational Data:** Person names from headers & signatures (`[PERSON_NAME]`), company names (`[COMPANY]`), postal addresses (`[ADDRESS]`), phone numbers (`[PHONE]`), tax/national IDs (`[TAX_ID]`, `[NATIONAL_ID]`), and ticket IDs (`[TICKET_ID]`).
- **Infrastructure & Network:** Consistent domain/host mapping (`DOMENA.PL`, `DOMAIN.COM`, `SERVER.HOST`), email redaction, and valid IPv4/IPv6 masking (`[IP_V4]`, `[IP_V6]`).
- **False-Positive Protection:** Preserves software versions (`PHP 8.4.28`), SMTP status codes (`451 4.7.650`), filenames (`.php`, `.html`, `.eml`, `.htaccess`), and configurable technical domain whitelists.

### 2. SOC Defang Mode (IOC Safe-Sharing)
Press `[D]` to switch between **Redact (DLP)** and **SOC Defang (IOC)**:
- Converts `https://evil.example/login` -> `hxxps://evil[.]example/login`
- Converts `203.0.113.55` -> `203[.]0[.]113[.]55`
- Converts `actor@evil.example` -> `actor[@]evil[.]example`

### 3. Security & Usability Features
- **Leak Risk Scoring:** Classifies every clipboard capture as `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
- **Clipboard Auto-Wipe TTL:** Automatically clears sensitive clipboard contents after a configurable timeout (default `60s`, toggle with `[T]`).
- **In-Memory Session Logs (`[L]`):** Review full event history and sanitized outputs in a RAM-only viewer (nothing written to disk).
- **Preview & Edit (`Alt+Shift+V` or `[V]`):** Inspect and adjust sanitized output before pasting.
- **Private Config Isolation:** Keep organization-specific whitelists in `config.json` (gitignored); publish only neutral `config.example.json`.

---

## Quick Start

1. *(Optional)* Copy `config.example.json` to `config.json` and customize your whitelists or host suffixes.
2. Run **`Start-ClipShield.bat`** (or `powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\src\ClipShield.ps1`).
3. Copy any text with **`Ctrl + C`** — ClipShield-DLP automatically detects the update via WinAPI `GetClipboardSequenceNumber()`, sanitizes the clipboard in RAM, logs the risk level, and starts the Auto-Wipe timer.

### Console Menu Controls
| Key | Action |
| --- | --- |
| `Q` / `Esc` | Quit application |
| `P` | Pause / Resume automatic `Ctrl+C` protection |
| `D` | Switch mode (`Redact (DLP)` <-> `SOC Defang (IOC)`) |
| `T` | Toggle Clipboard Auto-Wipe TTL (`60s` <-> `OFF`) |
| `V` / `Alt+Shift+V` | Open Preview & Edit dialog |
| `L` | Open in-memory Session Logs viewer |
| `A` | Process current clipboard manually |
| `N` | Toggle internal notes retention |
| `C` | Clear console & in-memory logs |

---

## Running Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\ClipShield.Tests.ps1
```

---

## Security & Architecture
See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the security boundary, zero-network guarantees, and operational notes.
