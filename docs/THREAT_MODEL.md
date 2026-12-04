# Threat Model & Security Architecture

## Security Guarantees

1. **Zero Network Footprint (Air-Gap Safe)**
   - ClipShield-DLP performs **no** HTTP/HTTPS requests, DNS lookups, telemetry calls, or socket connections.
   - `System.Net.IPAddress.TryParse()` is used strictly in-memory for RFC-compliant IPv6 syntax validation.

2. **Zero Disk Persistence of Sensitive Data**
   - Raw clipboard contents, redacted outputs, substitution maps, and session logs (`[L]`) live exclusively in process RAM and are discarded on exit.
   - Only read-only configuration (`config.json`, gitignored) is loaded from disk at startup.

3. **No Keyboard Hooks or Browser Injection**
   - Does **not** use `SetWindowsHookEx` global keyloggers or browser extensions/injected scripts.
   - Uses standard Windows User32 `GetClipboardSequenceNumber()` polling (`110 ms`) to detect clipboard updates cleanly without hooking input streams.

4. **Clipboard Auto-Wipe TTL**
   - After sanitizing sensitive text, ClipShield-DLP starts an optional TTL countdown (default: `60s`).
   - If the sanitized output remains in the clipboard when TTL expires, it clears the Windows clipboard automatically (`Clipboard.Clear()`).

## Out of Scope / Residual Risks

- **Windows Clipboard History (`Win+V`):** Windows itself may cache clipboard entries prior to redaction if OS Clipboard History is enabled by the user. Disabling OS Clipboard History is recommended for high-sensitivity environments.
- **Endpoint DLP Agents:** Corporate EDR/DLP software monitors clipboard read/write events at the OS boundary (`powershell.exe`). Use only in accordance with organizational security policies.
- **Heuristic Limits:** Regex + Shannon entropy detection minimizes false positives (e.g., preserving software versions and filenames) and does not replace dedicated enterprise secret-vault scanning on large repositories.
