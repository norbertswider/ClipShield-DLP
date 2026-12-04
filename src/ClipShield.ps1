#requires -Version 5.1
<#
.SYNOPSIS
    ClipShield-DLP — 100% Local Clipboard DLP, Secret Redactor & SOC Defanger for Windows.
.DESCRIPTION
    Runs in a dedicated PowerShell console window with live audit logs (RAM only),
    leak risk scoring, configurable clipboard Auto-Wipe TTL, SOC Defang mode,
    and a global Alt+Shift+V preview/edit dialog. Zero network calls, zero disk writes.
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    Start-Process -FilePath 'powershell.exe' -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`""
    )
    exit 0
}

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try { [Console]::TreatControlCAsInput = $true } catch {}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$modulePath = Join-Path -Path $PSScriptRoot -ChildPath 'ClipShield.Engine.psm1'
$localConfigPath = Join-Path -Path $repoRoot -ChildPath 'config.json'

if (-not (Test-Path -LiteralPath $modulePath)) {
    Write-Host "[ERROR] Missing engine module: $modulePath" -ForegroundColor Red
    Read-Host 'Press Enter to exit'
    exit 1
}

Import-Module -Name $modulePath -Force

$engineCfg = if (Test-Path -LiteralPath $localConfigPath) {
    New-ClipShieldConfig -ConfigPath $localConfigPath
}
else {
    New-ClipShieldConfig
}

$script:AppState = @{
    AutoOnCtrlC       = $true
    Mode              = 'Redact'   # 'Redact' or 'Defang'
    AutoWipeEnabled   = ($engineCfg.ClipboardWipeSeconds -gt 0)
    WipeSeconds       = if ($engineCfg.ClipboardWipeSeconds -gt 0) { [int]$engineCfg.ClipboardWipeSeconds } else { 60 }
    WipeDeadlineUtc   = $null
    EngineConfig      = $engineCfg
    LastOutputHash    = ''
    LastSeenRawHash   = ''
    LastSummary       = ''
    WinApiAvailable   = $false
    Running           = $true
    SessionLogs       = (New-Object System.Collections.Generic.List[string])
    MaxSessionLogs    = 250
}

$winApiCode = @'
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;

public static class ClipShieldWinApi {
    public const int WM_HOTKEY = 0x0312;
    public const uint MOD_ALT = 0x0001;
    public const uint MOD_SHIFT = 0x0004;
    public const uint MOD_NOREPEAT = 0x4000;

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    [DllImport("user32.dll")]
    public static extern uint GetClipboardSequenceNumber();
}

public class ClipShieldHotkeyWindow : NativeWindow, IDisposable {
    public event Action<int> HotKeyPressed;

    public ClipShieldHotkeyWindow() {
        CreateHandle(new CreateParams());
    }

    protected override void WndProc(ref Message m) {
        if (m.Msg == ClipShieldWinApi.WM_HOTKEY) {
            var handler = HotKeyPressed;
            if (handler != null) {
                handler(m.WParam.ToInt32());
            }
        }
        base.WndProc(ref m);
    }

    public void Dispose() {
        if (Handle != IntPtr.Zero) {
            DestroyHandle();
        }
    }
}
'@

try {
    Add-Type -TypeDefinition $winApiCode -ReferencedAssemblies 'System.Windows.Forms.dll' -ErrorAction Stop
    $script:AppState.WinApiAvailable = $true
}
catch {
    $script:AppState.WinApiAvailable = $false
}

function Add-SessionLogEntry {
    param([Parameter(Mandatory = $true)][string]$Entry)
    $script:AppState.SessionLogs.Add($Entry)
    if ($script:AppState.SessionLogs.Count -gt $script:AppState.MaxSessionLogs) {
        $script:AppState.SessionLogs.RemoveAt(0)
    }
}

function Write-AppLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('Info', 'Success', 'Warn', 'Error', 'Critical')][string]$Level = 'Info',
        [string]$ExtraDetail = ''
    )
    $ts = (Get-Date).ToString('HH:mm:ss')
    $color = switch ($Level) {
        'Critical' { 'Red' }
        'Error'    { 'Red' }
        'Warn'     { 'Yellow' }
        'Success'  { 'Green' }
        default    { 'Gray' }
    }
    $line = "[$ts] $Message"
    Write-Host $line -ForegroundColor $color

    $fullEntry = if ([string]::IsNullOrWhiteSpace($ExtraDetail)) { $line } else { "$line`n$ExtraDetail" }
    Add-SessionLogEntry -Entry $fullEntry
}

function Show-ConsoleHeader {
    Clear-Host
    $statusLabel = if ($script:AppState.AutoOnCtrlC) { 'ACTIVE (Ctrl+C)' } else { 'PAUSED' }
    $modeLabel   = if ($script:AppState.Mode -eq 'Redact') { 'REDACT (DLP)' } else { 'SOC DEFANG (IOC)' }
    $wipeLabel   = if ($script:AppState.AutoWipeEnabled) { "$($script:AppState.WipeSeconds)s" } else { 'OFF' }
    $notesLabel  = if ($script:AppState.EngineConfig.IncludeInternalNotes) { 'ON' } else { 'OFF' }

    $Host.UI.RawUI.WindowTitle = "ClipShield-DLP [$modeLabel | $statusLabel]"

    Write-Host '==============================================================================' -ForegroundColor Cyan
    Write-Host '  ClipShield-DLP  |  100% Local Clipboard DLP, Secret Redactor & SOC Defanger ' -ForegroundColor Cyan
    Write-Host '==============================================================================' -ForegroundColor Cyan
    Write-Host -NoNewline '  Mode: '
    Write-Host $modeLabel -ForegroundColor $(if ($script:AppState.Mode -eq 'Redact') { 'Cyan' } else { 'Magenta' }) -NoNewline
    Write-Host -NoNewline '  |  Guard: '
    Write-Host $statusLabel -ForegroundColor $(if ($script:AppState.AutoOnCtrlC) { 'Green' } else { 'Yellow' }) -NoNewline
    Write-Host "  |  Auto-Wipe: $wipeLabel  |  Notes: $notesLabel" -ForegroundColor White
    Write-Host '------------------------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host '  MENU:' -ForegroundColor White
    Write-Host '   [Q] / [Esc] Quit                  [D] Switch Mode (Redact <-> SOC Defang)' -ForegroundColor Yellow
    Write-Host '   [P]         Pause / Resume        [T] Toggle Clipboard Auto-Wipe TTL' -ForegroundColor Gray
    Write-Host '   [V]         Preview (Alt+Shift+V) [L] Session Logs Viewer (RAM only)' -ForegroundColor Cyan
    Write-Host '   [A]         Process Clipboard Now [N] Toggle Internal Notes' -ForegroundColor Gray
    Write-Host '   [C]         Clear Console & Logs' -ForegroundColor Gray
    Write-Host '==============================================================================' -ForegroundColor Cyan
    Write-Host ''
}

function Get-TextSha256 {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash)).Replace('-', '')
    }
    finally {
        $sha.Dispose()
    }
}

function Get-ClipboardTextSafe {
    for ($i = 0; $i -lt 8; $i++) {
        try {
            if ([System.Windows.Forms.Clipboard]::ContainsText()) {
                return [System.Windows.Forms.Clipboard]::GetText([System.Windows.Forms.TextDataFormat]::UnicodeText)
            }
            return ''
        }
        catch {
            Start-Sleep -Milliseconds 35
        }
    }
    return ''
}

function Set-ClipboardTextSafe {
    param([Parameter(Mandatory = $true)][string]$Text)
    for ($i = 0; $i -lt 8; $i++) {
        try {
            [System.Windows.Forms.Clipboard]::SetText($Text, [System.Windows.Forms.TextDataFormat]::UnicodeText)
            return $true
        }
        catch {
            Start-Sleep -Milliseconds 35
        }
    }
    return $false
}

function Clear-ClipboardSafe {
    for ($i = 0; $i -lt 6; $i++) {
        try {
            [System.Windows.Forms.Clipboard]::Clear()
            return $true
        }
        catch {
            Start-Sleep -Milliseconds 35
        }
    }
    return $false
}

function Invoke-ClipboardProcess {
    param(
        [switch]$FromAutoListener,
        [switch]$BySequenceChange
    )

    $rawText = Get-ClipboardTextSafe
    if ([string]::IsNullOrWhiteSpace($rawText)) {
        if ($FromAutoListener -and $BySequenceChange) {
            Write-AppLog -Message 'Clipboard changed (non-text or empty).' -Level 'Warn'
        }
        elseif (-not $FromAutoListener) {
            Write-AppLog -Message 'Clipboard is empty or has no text.' -Level 'Warn'
        }
        $script:AppState.WipeDeadlineUtc = $null
        return $null
    }

    $currentHash = Get-TextSha256 -Value $rawText
    if ($script:AppState.LastOutputHash -and $currentHash -eq $script:AppState.LastOutputHash) {
        if ($BySequenceChange -or -not $FromAutoListener) {
            Write-AppLog -Message 'Ctrl+C detected -> clipboard already contains sanitized text.' -Level 'Info'
        }
        return @{ Text = $rawText; Summary = $script:AppState.LastSummary }
    }

    if ($FromAutoListener -and -not $BySequenceChange -and $script:AppState.LastSeenRawHash -and $currentHash -eq $script:AppState.LastSeenRawHash) {
        return $null
    }
    $script:AppState.LastSeenRawHash = $currentHash

    try {
        $res = Invoke-ClipShieldTransform -Text $rawText -Config $script:AppState.EngineConfig -Mode $script:AppState.Mode
        $summary = Format-ClipShieldSummary -Result $res
        $riskLevel = $res.Risk.Level
        $riskReasons = ($res.Risk.Reasons -join ', ')
        $outHash = Get-TextSha256 -Value $res.Text

        if ($outHash -eq $currentHash) {
            $script:AppState.LastOutputHash = $outHash
            $script:AppState.LastSummary = "Risk: LOW | No sensitive patterns ($($rawText.Length) chars)"
            $script:AppState.WipeDeadlineUtc = $null
            Write-AppLog -Message "Ctrl+C -> [Risk: LOW] No sensitive data found ($($rawText.Length) chars, unchanged)." -Level 'Info'
            return @{ Text = $res.Text; Summary = $script:AppState.LastSummary }
        }

        $ok = Set-ClipboardTextSafe -Text $res.Text
        if (-not $ok) {
            Write-AppLog -Message 'Failed to write sanitized output to clipboard (locked by another app).' -Level 'Error'
            return $null
        }

        $script:AppState.LastOutputHash = $outHash
        $script:AppState.LastSummary = "Risk: $riskLevel ($riskReasons) | $summary"

        if ($script:AppState.AutoWipeEnabled) {
            $script:AppState.WipeDeadlineUtc = (Get-Date).ToUniversalTime().AddSeconds($script:AppState.WipeSeconds)
        }

        $logLevel = switch ($riskLevel) {
            'CRITICAL' { 'Critical' }
            'HIGH'     { 'Warn' }
            default    { 'Success' }
        }

        $safePreview = ($res.Text -replace '\s+', ' ').Trim()
        if ($safePreview.Length -gt 95) { $safePreview = $safePreview.Substring(0, 95) + '...' }

        $detailBlock = "  [Risk: $riskLevel | $riskReasons]`n  --- Sanitized Output ($($res.Text.Length) chars) ---`n$($res.Text)`n  ---------------------------------------------"
        Write-AppLog -Message "Ctrl+C -> [Risk: $riskLevel] $summary" -Level $logLevel -ExtraDetail $detailBlock
        Write-AppLog -Message "  Preview: $safePreview" -Level 'Info'

        return @{ Text = $res.Text; Summary = $script:AppState.LastSummary; Result = $res }
    }
    catch {
        Write-AppLog -Message "Processing error: $($_.Exception.Message)" -Level 'Error'
        return $null
    }
}

function New-TextDialogShell {
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$StatusText,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$BodyText,
        [switch]$ReadOnly
    )

    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.Size = New-Object System.Drawing.Size(820, 580)
    $form.MinimumSize = New-Object System.Drawing.Size(540, 360)
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
    $form.TopMost = $true
    $form.BackColor = [System.Drawing.Color]::FromArgb(24, 26, 32)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(236, 239, 244)
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $form.KeyPreview = $true

    $lblStatus = New-Object System.Windows.Forms.Label
    $lblStatus.Text = $StatusText
    $lblStatus.Dock = [System.Windows.Forms.DockStyle]::Top
    $lblStatus.Height = 36
    $lblStatus.Padding = New-Object System.Windows.Forms.Padding(12, 9, 12, 4)
    $lblStatus.BackColor = [System.Drawing.Color]::FromArgb(34, 38, 48)
    $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(136, 192, 208)

    $txtBox = New-Object System.Windows.Forms.TextBox
    $txtBox.Multiline = $true
    $txtBox.ReadOnly = [bool]$ReadOnly
    $txtBox.ScrollBars = [System.Windows.Forms.ScrollBars]::Both
    $txtBox.WordWrap = $true
    $txtBox.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtBox.Font = New-Object System.Drawing.Font('Consolas', 10)
    $txtBox.BackColor = [System.Drawing.Color]::FromArgb(18, 20, 25)
    $txtBox.ForeColor = [System.Drawing.Color]::FromArgb(236, 239, 244)
    $txtBox.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $txtBox.Text = ($BodyText -replace "`n", "`r`n")
    $txtBox.SelectionStart = 0
    $txtBox.SelectionLength = 0

    $panelBottom = New-Object System.Windows.Forms.Panel
    $panelBottom.Dock = [System.Windows.Forms.DockStyle]::Bottom
    $panelBottom.Height = 52
    $panelBottom.BackColor = [System.Drawing.Color]::FromArgb(30, 34, 42)
    $panelBottom.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 10)

    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = 'Close (Esc)'
    $btnClose.Width = 115
    $btnClose.Height = 32
    $btnClose.Dock = [System.Windows.Forms.DockStyle]::Left
    $btnClose.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnClose.BackColor = [System.Drawing.Color]::FromArgb(59, 66, 82)
    $btnClose.ForeColor = [System.Drawing.Color]::White
    $btnClose.FlatAppearance.BorderSize = 0
    $btnClose.Add_Click({ $form.Close() })

    $panelBottom.Controls.Add($btnClose)
    $form.Controls.Add($txtBox)
    $form.Controls.Add($panelBottom)
    $form.Controls.Add($lblStatus)

    return @{
        Form        = $form
        StatusLabel = $lblStatus
        TextBox     = $txtBox
        BottomPanel = $panelBottom
    }
}

function Show-PreviewWindow {
    $rawText = Get-ClipboardTextSafe
    if ([string]::IsNullOrWhiteSpace($rawText)) {
        Write-AppLog -Message 'Preview: clipboard is empty.' -Level 'Warn'
        return
    }

    $currentHash = Get-TextSha256 -Value $rawText
    if ($script:AppState.LastOutputHash -and $currentHash -eq $script:AppState.LastOutputHash) {
        $previewText = $rawText
        $summaryText = if ($script:AppState.LastSummary) { $script:AppState.LastSummary } else { 'Sanitized clipboard content.' }
    }
    else {
        $res = Invoke-ClipShieldTransform -Text $rawText -Config $script:AppState.EngineConfig -Mode $script:AppState.Mode
        $previewText = $res.Text
        $summaryText = "Risk: $($res.Risk.Level) | " + (Format-ClipShieldSummary -Result $res)
    }

    $dlg = New-TextDialogShell `
        -Title "ClipShield-DLP — Preview & Edit ($($script:AppState.Mode) | Alt+Shift+V)" `
        -StatusText $summaryText `
        -BodyText $previewText

    $btnCopy = New-Object System.Windows.Forms.Button
    $btnCopy.Text = 'Save to Clipboard (Ctrl+Enter)'
    $btnCopy.Width = 225
    $btnCopy.Height = 32
    $btnCopy.Dock = [System.Windows.Forms.DockStyle]::Right
    $btnCopy.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnCopy.BackColor = [System.Drawing.Color]::FromArgb(46, 134, 95)
    $btnCopy.ForeColor = [System.Drawing.Color]::White
    $btnCopy.FlatAppearance.BorderSize = 0

    $copyAndClose = {
        $finalText = ($dlg.TextBox.Text -replace "`r`n", "`n")
        $script:AppState.LastOutputHash = Get-TextSha256 -Value $finalText
        $script:AppState.LastSummary = $summaryText
        if (Set-ClipboardTextSafe -Text $finalText) {
            if ($script:AppState.AutoWipeEnabled) {
                $script:AppState.WipeDeadlineUtc = (Get-Date).ToUniversalTime().AddSeconds($script:AppState.WipeSeconds)
            }
            Write-AppLog -Message 'Preview: saved edited text to clipboard.' -Level 'Success'
            $dlg.Form.Close()
        }
    }

    $btnCopy.Add_Click($copyAndClose)
    $dlg.Form.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $dlg.Form.Close() }
        elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { & $copyAndClose }
    })

    $dlg.BottomPanel.Controls.Add($btnCopy)
    [void]$dlg.Form.ShowDialog()
    $dlg.Form.Dispose()
}

function Show-LogsWindow {
    $logsText = if ($script:AppState.SessionLogs.Count -gt 0) {
        $script:AppState.SessionLogs -join "`n`n"
    }
    else {
        'No session events recorded yet.'
    }

    $dlg = New-TextDialogShell `
        -Title 'ClipShield-DLP — In-Memory Session Logs' `
        -StatusText "Entries in RAM: $($script:AppState.SessionLogs.Count) (zero disk persistence)" `
        -BodyText $logsText `
        -ReadOnly

    $dlg.TextBox.SelectionStart = $dlg.TextBox.TextLength
    $dlg.TextBox.ScrollToCaret()

    $btnCopyLogs = New-Object System.Windows.Forms.Button
    $btnCopyLogs.Text = 'Copy Logs'
    $btnCopyLogs.Width = 140
    $btnCopyLogs.Height = 32
    $btnCopyLogs.Dock = [System.Windows.Forms.DockStyle]::Right
    $btnCopyLogs.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnCopyLogs.BackColor = [System.Drawing.Color]::FromArgb(46, 134, 95)
    $btnCopyLogs.ForeColor = [System.Drawing.Color]::White
    $btnCopyLogs.FlatAppearance.BorderSize = 0

    $btnClearLogs = New-Object System.Windows.Forms.Button
    $btnClearLogs.Text = 'Clear History'
    $btnClearLogs.Width = 130
    $btnClearLogs.Height = 32
    $btnClearLogs.Dock = [System.Windows.Forms.DockStyle]::Right
    $btnClearLogs.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btnClearLogs.BackColor = [System.Drawing.Color]::FromArgb(140, 72, 72)
    $btnClearLogs.ForeColor = [System.Drawing.Color]::White
    $btnClearLogs.FlatAppearance.BorderSize = 0

    $btnCopyLogs.Add_Click({
        $payload = ($dlg.TextBox.Text -replace "`r`n", "`n")
        $script:AppState.LastOutputHash = Get-TextSha256 -Value $payload
        $script:AppState.LastSummary = 'Session logs copied.'
        if (Set-ClipboardTextSafe -Text $payload) {
            $dlg.StatusLabel.Text = 'Session logs copied to clipboard (protected from re-redaction).'
        }
    })

    $btnClearLogs.Add_Click({
        $script:AppState.SessionLogs.Clear()
        $dlg.TextBox.Text = 'Session logs cleared.'
        $dlg.StatusLabel.Text = 'Entries in RAM: 0'
    })

    $dlg.Form.Add_KeyDown({
        param($sender, $e)
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $dlg.Form.Close() }
    })

    $dlg.BottomPanel.Controls.Add($btnClearLogs)
    $dlg.BottomPanel.Controls.Add($btnCopyLogs)
    [void]$dlg.Form.ShowDialog()
    $dlg.Form.Dispose()
}

# Single instance guard
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\ClipShield_DLP_Console_v1', [ref]$createdNew)
if (-not $createdNew) {
    Write-Host 'ClipShield-DLP is already running in another window.' -ForegroundColor Yellow
    Start-Sleep -Seconds 2
    exit 0
}

$hotkeyWindow = $null
$previewHotkeyOk = $false
if ($script:AppState.WinApiAvailable) {
    $hotkeyWindow = New-Object ClipShieldHotkeyWindow
    $mods = [ClipShieldWinApi]::MOD_ALT -bor [ClipShieldWinApi]::MOD_SHIFT -bor [ClipShieldWinApi]::MOD_NOREPEAT
    $previewHotkeyOk = [ClipShieldWinApi]::RegisterHotKey($hotkeyWindow.Handle, 2, $mods, 0x56)
    if ($previewHotkeyOk) {
        $hotkeyWindow.add_HotKeyPressed({
            param($id)
            if ($id -eq 2) { Show-PreviewWindow }
        })
    }
}

$initialClip = Get-ClipboardTextSafe
if (-not [string]::IsNullOrWhiteSpace($initialClip)) {
    $script:AppState.LastSeenRawHash = Get-TextSha256 -Value $initialClip
}
$lastSeq = if ($script:AppState.WinApiAvailable) { [ClipShieldWinApi]::GetClipboardSequenceNumber() } else { 0 }

Show-ConsoleHeader
$cfgStatus = if (Test-Path -LiteralPath $localConfigPath) { 'custom config.json loaded' } else { 'default built-in rules' }
Write-AppLog -Message ("Started ClipShield-DLP ($cfgStatus, listener: " + $(if ($script:AppState.WinApiAvailable) { 'WinAPI Sequence' } else { 'Hash Poll' }) + ").") -Level 'Success'
if ($previewHotkeyOk) {
    Write-AppLog -Message 'Global preview hotkey Alt+Shift+V registered.' -Level 'Info'
}
else {
    Write-AppLog -Message 'Global Alt+Shift+V unavailable — use [V] in this window.' -Level 'Warn'
}
Write-AppLog -Message 'Waiting for Ctrl+C...' -Level 'Info'

try {
    while ($script:AppState.Running) {
        [System.Windows.Forms.Application]::DoEvents()

        # Keyboard menu handling
        while (-not [Console]::IsInputRedirected -and [Console]::KeyAvailable) {
            $keyInfo = [Console]::ReadKey($true)
            $hasCtrlOrAlt = ($keyInfo.Modifiers -band ([System.ConsoleModifiers]::Control -bor [System.ConsoleModifiers]::Alt)) -ne 0
            if ($hasCtrlOrAlt -and $keyInfo.Key -ne [System.ConsoleKey]::Escape) { continue }
            $keyChar = [char]::ToUpperInvariant($keyInfo.KeyChar)

            if ($keyInfo.Key -eq [System.Windows.Forms.Keys]::Escape -or $keyChar -eq 'Q') {
                $script:AppState.Running = $false
                Write-AppLog -Message 'Shutting down ClipShield-DLP...' -Level 'Warn'
                break
            }
            elseif ($keyChar -eq 'P') {
                $script:AppState.AutoOnCtrlC = -not $script:AppState.AutoOnCtrlC
                Show-ConsoleHeader
                if ($script:AppState.AutoOnCtrlC) {
                    if ($script:AppState.WinApiAvailable) { $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber() }
                    Write-AppLog -Message 'Auto-protection RESUMED.' -Level 'Success'
                }
                else {
                    Write-AppLog -Message 'Auto-protection PAUSED (normal Ctrl+C).' -Level 'Warn'
                }
            }
            elseif ($keyChar -eq 'D') {
                $script:AppState.Mode = if ($script:AppState.Mode -eq 'Redact') { 'Defang' } else { 'Redact' }
                $script:AppState.LastOutputHash = ''
                Show-ConsoleHeader
                Write-AppLog -Message "Switched mode to: $($script:AppState.Mode)." -Level 'Info'
            }
            elseif ($keyChar -eq 'T') {
                $script:AppState.AutoWipeEnabled = -not $script:AppState.AutoWipeEnabled
                if (-not $script:AppState.AutoWipeEnabled) { $script:AppState.WipeDeadlineUtc = $null }
                Show-ConsoleHeader
                Write-AppLog -Message ("Clipboard Auto-Wipe TTL: " + $(if ($script:AppState.AutoWipeEnabled) { "$($script:AppState.WipeSeconds)s" } else { 'OFF' })) -Level 'Info'
            }
            elseif ($keyChar -eq 'V') {
                Show-PreviewWindow
                if ($script:AppState.WinApiAvailable) { $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber() }
            }
            elseif ($keyChar -eq 'L') {
                Show-LogsWindow
                if ($script:AppState.WinApiAvailable) { $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber() }
            }
            elseif ($keyChar -eq 'A') {
                $null = Invoke-ClipboardProcess
                if ($script:AppState.WinApiAvailable) { $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber() }
            }
            elseif ($keyChar -eq 'N') {
                $script:AppState.EngineConfig.IncludeInternalNotes = -not $script:AppState.EngineConfig.IncludeInternalNotes
                Show-ConsoleHeader
                Write-AppLog -Message ("Internal notes retention: " + $(if ($script:AppState.EngineConfig.IncludeInternalNotes) { 'ON' } else { 'OFF' })) -Level 'Info'
            }
            elseif ($keyChar -eq 'C') {
                $script:AppState.SessionLogs.Clear()
                Show-ConsoleHeader
                Write-AppLog -Message 'Logs cleared. Waiting for Ctrl+C...' -Level 'Info'
            }
        }

        if (-not $script:AppState.Running) { break }

        # Clipboard Auto-Wipe TTL enforcement
        if ($script:AppState.AutoWipeEnabled -and $null -ne $script:AppState.WipeDeadlineUtc) {
            if ((Get-Date).ToUniversalTime() -ge $script:AppState.WipeDeadlineUtc) {
                $script:AppState.WipeDeadlineUtc = $null
                $curText = Get-ClipboardTextSafe
                if (-not [string]::IsNullOrEmpty($curText)) {
                    $curHash = Get-TextSha256 -Value $curText
                    if ($curHash -eq $script:AppState.LastOutputHash) {
                        if (Clear-ClipboardSafe) {
                            $script:AppState.LastOutputHash = ''
                            $script:AppState.LastSeenRawHash = ''
                            if ($script:AppState.WinApiAvailable) { $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber() }
                            Write-AppLog -Message "[AUTO-WIPE] Clipboard cleared after $($script:AppState.WipeSeconds)s TTL." -Level 'Warn'
                        }
                    }
                }
            }
        }

        # Clipboard change detection
        if ($script:AppState.AutoOnCtrlC) {
            if ($script:AppState.WinApiAvailable) {
                $curSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber()
                if ($curSeq -ne $lastSeq) {
                    Start-Sleep -Milliseconds 120
                    $null = Invoke-ClipboardProcess -FromAutoListener -BySequenceChange
                    $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber()
                }
            }
            else {
                $null = Invoke-ClipboardProcess -FromAutoListener
            }
        }
        elseif ($script:AppState.WinApiAvailable) {
            $lastSeq = [ClipShieldWinApi]::GetClipboardSequenceNumber()
        }

        Start-Sleep -Milliseconds 110
    }
}
finally {
    if ($hotkeyWindow) {
        if ($script:AppState.WinApiAvailable -and $previewHotkeyOk) {
            [void][ClipShieldWinApi]::UnregisterHotKey($hotkeyWindow.Handle, 2)
        }
        $hotkeyWindow.Dispose()
    }
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
