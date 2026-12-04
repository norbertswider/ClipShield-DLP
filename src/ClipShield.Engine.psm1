#requires -Version 5.1
<#
.SYNOPSIS
    ClipShield-DLP Core Engine (100% offline DLP, PII/Secret Redactor & SOC IOC Defanger).
.DESCRIPTION
    Deterministic local-only text sanitization module with two operational modes:
      - Redact: masks PII, credentials, API keys, JWTs, PEM private keys, connection strings,
                domains, hosts, and IPs while preserving technical diagnostics.
      - Defang: safely defangs malicious IOCs (hxxps://, 198[.]51[.]100[.]42, evil[.]example)
                for SOC incident reports and threat intelligence sharing.
#>

Set-StrictMode -Version Latest

function New-ClipShieldConfig {
    [CmdletBinding()]
    param(
        [string]$ConfigPath = ''
    )

    $cfg = @{
        NumberMultiple       = $true
        IncludeInternalNotes = $true
        FilterSystemNoise    = $true
        EnableEntropyCheck   = $true
        FreeEmailMode        = 'keep_domain'
        ClipboardWipeSeconds = 60

        CustomHostSuffixes   = @(
            'cloud-host.example',
            'hosting-node.example'
        )
        AlwaysRedactTerms    = @()
        HostWhitelist        = @(
            'panel.cloud-host.example',
            'mail.cloud-host.example',
            'status.cloud-host.example'
        )
        EmailWhitelist       = @(
            'support@example.com',
            'security@example.com'
        )
        FreeEmailDomains     = @(
            'gmail.com', 'googlemail.com',
            'wp.pl', 'onet.pl', 'poczta.onet.pl', 'op.pl', 'vp.pl', 'autograf.pl',
            'o2.pl', 'tlen.pl', 'prokonto.pl', 'go2.pl',
            'interia.pl', 'interia.eu', 'poczta.fm',
            'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
            'yahoo.com', 'icloud.com', 'me.com',
            'proton.me', 'protonmail.com', 'gazeta.pl'
        )
        DomainWhitelist      = @(
            'google.com', 'gmail.com', 'outlook.com', 'microsoft.com', 'office365.com', 'live.com',
            'cloudflare.com', 'wordpress.org', 'wordpress.com', 'php.net', 'ioncube.com',
            'letsencrypt.org', 'github.com', 'w3.org', 'ietf.org', 'mozilla.org', 'iana.org'
        )
        FileExtensions       = @(
            'php', 'phtml', 'html', 'htm', 'xhtml', 'css', 'scss', 'less',
            'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx',
            'json', 'xml', 'yml', 'yaml', 'toml', 'txt', 'log', 'eml', 'msg',
            'pdf', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'avif', 'bmp',
            'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'tgz',
            'sql', 'csv', 'tsv', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt',
            'htaccess', 'htpasswd', 'ini', 'conf', 'cfg', 'cnf', 'env',
            'sh', 'bash', 'zsh', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'py', 'rb', 'go', 'rs',
            'java', 'class', 'jar', 'exe', 'dll', 'so', 'bin', 'iso',
            'pem', 'crt', 'cer', 'key', 'csr', 'pfx', 'p12',
            'lock', 'md', 'bak', 'tmp', 'swp', 'map', 'woff', 'woff2', 'ttf', 'eot'
        )
        MultiPartTlds        = @(
            'com.pl', 'net.pl', 'org.pl', 'info.pl', 'edu.pl', 'gov.pl', 'biz.pl',
            'waw.pl', 'warszawa.pl', 'krakow.pl', 'wroc.pl', 'wroclaw.pl', 'poznan.pl',
            'gdansk.pl', 'lodz.pl', 'katowice.pl', 'szczecin.pl', 'lublin.pl', 'sklep.pl',
            'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au'
        )
        KnownTlds            = @(
            'pl', 'com.pl', 'net.pl', 'org.pl', 'info.pl', 'edu.pl', 'gov.pl', 'biz.pl',
            'waw.pl', 'warszawa.pl', 'krakow.pl', 'wroc.pl', 'wroclaw.pl', 'poznan.pl',
            'gdansk.pl', 'lodz.pl', 'katowice.pl', 'szczecin.pl', 'lublin.pl', 'sklep.pl',
            'com', 'eu', 'net', 'org', 'io', 'de', 'uk', 'co.uk', 'org.uk', 'co', 'biz',
            'info', 'online', 'store', 'shop', 'dev', 'app', 'cloud', 'tech', 'xyz', 'site',
            'me', 'tv', 'cc', 'pro', 'agency', 'studio', 'digital', 'services', 'solutions',
            'it', 'fr', 'nl', 'cz', 'sk', 'us', 'ca', 'at', 'ch', 'se', 'no', 'dk', 'fi',
            'es', 'pt', 'be', 'hu', 'ro', 'bg', 'lt', 'lv', 'ee', 'ua', 'space', 'club', 'blog',
            'example'
        )
        CommonWordStopList   = @(
            'pan', 'pani', 'pana', 'panią', 'państwo', 'szanowny', 'szanowna', 'szanowni',
            'witam', 'dzień', 'dobry', 'pozdrawiam', 'poważaniem', 'szacunku', 'dzięki', 'dziękuję',
            'best', 'regards', 'kind', 'warm', 'sincerely', 'thanks', 'thank', 'you', 'hello', 'dear',
            'biuro', 'firma', 'spółka', 'spolka', 'dział', 'dzial', 'zespół', 'zespol', 'team',
            'obsługa', 'obsluga', 'obsługi', 'obslugi', 'klient', 'klienta', 'support', 'helpdesk',
            'pomoc', 'techniczna', 'techniczny', 'serwis', 'centrum', 'studio', 'agencja', 'kancelaria',
            'sklep', 'hosting', 'domena', 'domeny', 'serwer', 'serwera', 'poczta', 'mail', 'email',
            'kontakt', 'informacja', 'informacje', 'info', 'admin', 'administrator', 'root', 'user',
            'użytkownik', 'uzytkownik', 'system', 'agent', 'zgłoszenie', 'zgloszenie', 'ticket',
            'zgłoszenia', 'zgloszenia', 'temat', 'subject', 'treść', 'tresc', 'wiadomość', 'wiadomosc',
            'nadawca', 'odbiorca', 'właściciel', 'wlasciciel', 'owner', 'from', 'author', 'autor',
            'data', 'godzina', 'dzisiaj', 'wczoraj', 'today', 'yesterday', 'polska', 'polski', 'polskie',
            'nowy', 'nowa', 'nowe', 'stary', 'stara', 'stare', 'brak', 'błąd', 'blad', 'error', 'test',
            'grupa', 'group', 'company', 'office', 'sales', 'billing', 'noreply', 'no-reply',
            'proszę', 'prosze', 'please', 'pilne', 'urgent', 'sprawa', 'odpowiedź', 'odpowiedz',
            'ticket', 'filters', 'więcej', 'rozwiąż', 'przenieś', 'spam', 'nowe', 'zaległe', 'wszyscy',
            'utwórz', 'załączniki', 'początek', 'adresu', 'chrome', 'gościa', 'panel', 'dane',
            'przelewu', 'proforma', 'faktura', 'certyfikat', 'dodaj', 'tag', 'polska', 'warsaw',
            'bezpieczna', 'usługa', 'cena', 'brutto', 'netto', 'razem', 'kwota', 'wartość',
            'customer', 'client', 'sir', 'madam', 'kliencie', 'klientko', 'państwu', 'państwa',
            'sender', 'recipient', 'beneficiary', 'payer', 'payee', 'amount', 'reference',
            'date', 'expected', 'sent', 'tomorrow', 'jutro', 'here', 'everyone', 'drogi', 'droga'
        )
    }

    if ($ConfigPath -and (Test-Path -LiteralPath $ConfigPath)) {
        try {
            $jsonRaw = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8)
            $userObj = $jsonRaw | ConvertFrom-Json
            foreach ($prop in $userObj.PSObject.Properties) {
                if ($cfg.ContainsKey($prop.Name)) {
                    if ($prop.Value -is [System.Array]) {
                        $cfg[$prop.Name] = @($prop.Value)
                    }
                    else {
                        $cfg[$prop.Name] = $prop.Value
                    }
                }
            }
        }
        catch {
            Write-Warning "Failed to load config file '$ConfigPath': $($_.Exception.Message)"
        }
    }

    return $cfg
}

function Get-ShannonEntropy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$InputText
    )

    if ([string]::IsNullOrEmpty($InputText)) { return 0.0 }

    $counts = @{}
    foreach ($ch in $InputText.ToCharArray()) {
        if ($counts.ContainsKey($ch)) { $counts[$ch]++ } else { $counts[$ch] = 1 }
    }

    $len = [double]$InputText.Length
    $entropy = 0.0
    foreach ($k in $counts.Keys) {
        $p = [double]$counts[$k] / $len
        $entropy -= $p * [Math]::Log($p, 2.0)
    }
    return $entropy
}

function Remove-TicketSystemNoise {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    $normalized = $Text -replace "`r`n", "`n" -replace "`r", "`n"
    $lines = $normalized -split "`n"
    $output = New-Object System.Collections.Generic.List[string]

    $systemNoiseRegex = [regex]::new(
        '^(?:\[?\d{2,4}[-./]\d{2}[-./]\d{2,4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?\]?\s*[-•|]?\s*)?(?:System\s*:?\s*)?(?:' +
        'Przeniesiono\s+(?:zgłoszenie\s+)?do\s+(?:departamentu|działu)|' +
        'Przekazano\s+(?:zgłoszenie\s+)?do\s+(?:departamentu|działu)|' +
        'Zmieniono\s+(?:poziom\s+)?SLA|Poziom\s+SLA\s+(?:został\s+)?zmieniony|' +
        'Dodano\s+tag(?:\s*:|\s+)|Usunięto\s+tag(?:\s*:|\s+)|' +
        'Przypisano\s+(?:zgłoszenie\s+)?do\b|Zmieniono\s+(?:agenta|właściciela|status)\s+na\b|' +
        'Rozwiązano\s+przez\b|' +
        'Ticket\s+transferred\s+to\b|Transferred\s+to\s+department\b|Department\s+changed\s+to\b|' +
        'SLA\s+level\s+changed\b|Changed\s+SLA\s+level\b|' +
        'Added\s+tag\b|Removed\s+tag\b|Tag\s+(?:added|removed)\b|' +
        'Ticket\s+assigned\s+to\b|Assigned\s+to\s*:|Changed\s+owner\s+to\b|Status\s+changed\s+to\b|Resolved\s+by\b' +
        ').*$',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )

    $internalNoteStartRegex = [regex]::new(
        '^\s*(?:\[?(?:Notatka\s+wewnętrzna|Internal\s+note|Prywatna\s+notatka|Private\s+note)\]?)\s*(?:[:\-•]|$)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    $messageHeaderRegex = [regex]::new(
        '^\s*(?:(?:Od|From|Nadawca|Klient|Agent)\s*:|[^\r\n]{2,60}\s+(?:napisał\(a\)?|wrote)\s*:)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )

    $skipNoteBlock = $false
    foreach ($line in $lines) {
        if (-not $Config.IncludeInternalNotes) {
            if ($internalNoteStartRegex.IsMatch($line)) {
                $skipNoteBlock = $true
                continue
            }
            if ($skipNoteBlock) {
                if ($messageHeaderRegex.IsMatch($line)) {
                    $skipNoteBlock = $false
                }
                else {
                    continue
                }
            }
        }

        if ($Config.FilterSystemNoise -and $systemNoiseRegex.IsMatch($line.Trim())) {
            continue
        }

        $output.Add($line)
    }

    $joined = ($output -join "`n") -replace "`n{3,}", "`n`n"
    return $joined.Trim()
}

function Get-RegistrableDomain {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $lower = $HostName.ToLowerInvariant().TrimEnd('.')
    $parts = $lower -split '\.'
    if ($parts.Length -le 2) {
        return $lower
    }

    $lastTwo = "$($parts[$parts.Length - 2]).$($parts[$parts.Length - 1])"
    if ($Config.MultiPartTlds -contains $lastTwo) {
        if ($parts.Length -ge 3) {
            return "$($parts[$parts.Length - 3]).$lastTwo"
        }
    }

    return $lastTwo
}

function Get-OrCreateHostToken {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )

    $key = $HostName.ToLowerInvariant().TrimEnd('.')
    if ($Context.HostMap.ContainsKey($key)) {
        return $Context.HostMap[$key]
    }

    $index = $Context.HostMap.Count + 1
    if ($index -eq 1 -or -not $Context.Config.NumberMultiple) {
        $token = 'SERVER.HOST'
    }
    else {
        $token = "SERVER$index.HOST"
    }

    $Context.HostMap[$key] = $token
    return $token
}

function Get-OrCreateDomainToken {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )

    $registrable = Get-RegistrableDomain -HostName $HostName -Config $Context.Config
    if ($Context.DomainMap.ContainsKey($registrable)) {
        return $Context.DomainMap[$registrable]
    }

    $isPolish = $registrable.EndsWith('.pl')
    if ($isPolish) {
        $Context.PlDomainCount++
        if ($Context.PlDomainCount -eq 1 -or -not $Context.Config.NumberMultiple) {
            $token = 'DOMENA.PL'
        }
        else {
            $token = "DOMENA$($Context.PlDomainCount).PL"
        }
    }
    else {
        $Context.GlobalDomainCount++
        if ($Context.GlobalDomainCount -eq 1 -or -not $Context.Config.NumberMultiple) {
            $token = 'DOMAIN.COM'
        }
        else {
            $token = "DOMAIN$($Context.GlobalDomainCount).COM"
        }
    }

    $Context.DomainMap[$registrable] = $token
    return $token
}

function ConvertTo-NameInflectionPattern {
    param([Parameter(Mandatory = $true)][string]$Token)

    if ($Token -match '^(.*(?:sk|ck|dzk))(i|a)$' -and $Token.Length -ge 5) {
        $stem = [regex]::Escape($Matches[1])
        return "$stem(?:iego|iemu|ich|im|ym|ej|i|a|e|ą|ę)"
    }

    if ($Token -match '^(.*)a$' -and $Token.Length -ge 4) {
        $stem = [regex]::Escape($Matches[1])
        return "$stem(?:a|y|i|ie|ę|ą|o)"
    }

    $escaped = [regex]::Escape($Token)
    if ($Token.Length -ge 4) {
        return "$escaped(?:a|owi|ewi|em|u|e|ie|i|y|ów|om)?"
    }
    return "$escaped(?:a|owi|em|u)?"
}

function Invoke-PersonRedaction {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )
    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    $stopSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($w in $Context.Config.CommonWordStopList) { [void]$stopSet.Add($w) }

    $fullPhrases = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    if ($Context.ContainsKey('KnownNames') -and $Context.KnownNames) {
        foreach ($n in $Context.KnownNames) {
            if (-not [string]::IsNullOrWhiteSpace($n)) { [void]$fullPhrases.Add($n.Trim()) }
        }
    }

    $headerSenderRegex = [regex]::new(
        '(?im)^[ \t]*(?:Od|From|Nadawca|Klient|Owner|Autor|Author|Właściciel(?:\s+zgłoszenia)?|Imi[ęe](?:\s+i\s+nazwisko)?|Full\s*Name|Contact\s*Person)\s*(?::[ \t]*|[ \t]*\t[ \t]*\r?\n[ \t]*)([^\r\n<]+?)(?:\s*<[^>]+>)?[ \t]*$'
    )
    foreach ($m in $headerSenderRegex.Matches($Text)) {
        $raw = ($m.Groups[1].Value -split '\s*\|\s*|\s+[-–]\s+')[0].Trim(' ', '"', "'", '-', '•', "`t")
        if ($raw.Length -ge 3 -and $raw -notmatch '@' -and $raw -notmatch '^https?://' -and $raw -notmatch '=\?') {
            [void]$fullPhrases.Add($raw)
        }
    }

    # Odbiorcy w nagłówkach Do:/To:/DW:/CC: (np. "Do: Jan Kowalski | Firma <...>" lub "Do: Jan Kowalski - Firma <...>")
    $recipientHeaderRegex = [regex]::new(
        '(?im)^[ \t]*(?:Do|To|DW|CC)\s*:\s*([^\r\n<]+?)\s*<[^>]+>'
    )
    foreach ($m in $recipientHeaderRegex.Matches($Text)) {
        $beforeSep = ($m.Groups[1].Value -split '\s*\|\s*|\s+[-–]\s+')[0].Trim(' ', '"', "'", "`t")
        if ($beforeSep -match '^([\p{Lu}][\p{L}-]{1,30}(?:\s+[\p{Lu}][\p{L}-]{1,30}){1,2})$') {
            [void]$fullPhrases.Add($Matches[1])
        }
        elseif ($beforeSep -match '"([\p{Lu}][\p{L}-]{2,30}(?:\s+[\p{Lu}][\p{L}-]{1,30})?)"') {
            [void]$fullPhrases.Add($Matches[1])
        }
    }

    # Autorzy przed "napisał(a)", "wrote", "dodał(a) notatkę", "zgłoszenie przypisane do", "otwórz ponownie" (także w nowej linii!)
    $wroteRegex = [regex]::new(
        '(?im)^[ \t]*([\p{Lu}][\p{L}-]{1,30}(?:\s+[\p{Lu}][\p{L}-]{1,30}){1,3})(?:[ \t]*\r?\n[ \t]*|[ \t]+)(?:napisał\(a\)?|napisał|napisała|wrote|dodał(?:a)?\s+notatkę|added\s+(?:a\s+)?note|zgłoszenie\s+przypisane\s+do|przypisał(?:a)?|otwórz\s+ponownie|rozwiązał(?:a)?|assigned|reopened|closed)\b:?'
    )
    foreach ($m in $wroteRegex.Matches($Text)) {
        [void]$fullPhrases.Add($m.Groups[1].Value.Trim())
    }

    # Powitania w treści (np. "Hi Alice,", "Dear John Smith,", "Cześć Marek,")
    $salutationNameRegex = [regex]::new(
        '(?m)^[ \t]*(?i:Hi|Hello|Dear|Cześć|Hej|Witaj|Dzień\s+dobry|Drogi|Droga)[ \t]+([\p{Lu}][\p{L}\p{N}-]{1,30}(?:[ \t]+[\p{Lu}][\p{L}\p{N}-]{1,30}){0,2})[ \t]*[,!:]?[ \t]*$'
    )
    foreach ($m in $salutationNameRegex.Matches($Text)) {
        $salCand = $m.Groups[1].Value.Trim()
        if ($salCand.Length -ge 3 -and -not $stopSet.Contains($salCand)) {
            [void]$fullPhrases.Add($salCand)
        }
    }

    # Etykiety w tabelach/formularzach z wartością w kolejnej linii (np. "Sender\nTomasz", "Recipient\nAcme User")
    $multilinePersonLabelRegex = [regex]::new(
        '(?im)^[ \t]*(?:Sender|Recipient|Beneficiary|Payer|Payee|Nadawca|Odbiorca|Beneficjent|Płatnik|Cardholder|Account\s+Holder|Full\s+Name|Imię\s+i\s+nazwisko)\s*:?[ \t]*\r?\n[ \t]*([^\r\n<>@]{2,50}?)[ \t]*$'
    )
    foreach ($m in $multilinePersonLabelRegex.Matches($Text)) {
        $valLine = $m.Groups[1].Value.Trim(' ', '"', "'", "`t")
        if ($valLine.Length -ge 2 -and $valLine -notmatch '[.?!/:\\]' -and $valLine -notmatch '^\d+$' -and -not $stopSet.Contains($valLine)) {
            [void]$fullPhrases.Add($valLine)
        }
    }

    $lines = $Text -split "`n"
    $sameLineGreetingRegex = [regex]::new(
        '(?i)^\s*(?:Pozdrawiam(?:\s+serdecznie|\s+gorąco)?|Z\s+poważaniem|Z\s+wyrazami\s+szacunku|Z\s+ukłonami|Łączę\s+pozdrowienia|Miłego\s+dnia|Best\s+regards|Kind\s+regards|Warm\s+regards|Regards|Sincerely|Thanks|Thank\s+you|Dzięki|Dziękuję)\s*[,!.\-:]+\s*([\p{Lu}][\p{L}]{1,30}(?:[\s-]+[\p{Lu}][\p{L}]{1,30}){0,3})\s*$'
    )
    $greetingRegex = [regex]::new(
        '(?i)^\s*(?:Pozdrawiam(?:\s+serdecznie|\s+gorąco)?|Z\s+poważaniem|Z\s+wyrazami\s+szacunku|Z\s+ukłonami|Łączę\s+pozdrowienia|Miłego\s+dnia|Best\s+regards|Kind\s+regards|Warm\s+regards|Regards|Sincerely|Thanks|Thank\s+you|Dzięki|Dziękuję)\b(?:\s*/\s*[\p{L}\s]{2,30})?[,!.\s]*$'
    )
    $signatureLineRegex = [regex]::new(
        '^\s*([\p{Lu}][\p{L}]{1,30}(?:[\s-]+[\p{Lu}][\p{L}]{1,30}){0,3})\s*$'
    )

    for ($i = 0; $i -lt $lines.Length; $i++) {
        $sameMatch = $sameLineGreetingRegex.Match($lines[$i])
        if ($sameMatch.Success) {
            $sigInline = $sameMatch.Groups[1].Value.Trim()
            $inlineWords = $sigInline -split '[\s-]+'
            if ($inlineWords.Length -gt 1 -or ($sigInline.Length -ge 3 -and -not $stopSet.Contains($sigInline))) {
                [void]$fullPhrases.Add($sigInline)
            }
            continue
        }
        if ($greetingRegex.IsMatch($lines[$i])) {
            $checked = 0
            for ($j = $i + 1; $j -lt $lines.Length -and $checked -lt 3; $j++) {
                $cand = $lines[$j].Trim()
                if ([string]::IsNullOrWhiteSpace($cand) -or $cand -match '^[-_=]{2,}$') { continue }
                $checked++
                if ($cand.Length -gt 60 -or $cand -match '[@\d/:]') { break }
                $sm = $signatureLineRegex.Match($cand)
                if ($sm.Success) {
                    $sigVal = $sm.Groups[1].Value.Trim()
                    $sigWords = $sigVal -split '[\s-]+'
                    if ($sigWords.Length -eq 1) {
                        if ($sigVal.Length -ge 3 -and -not $stopSet.Contains($sigVal)) {
                            [void]$fullPhrases.Add($sigVal)
                        }
                    }
                    else {
                        [void]$fullPhrases.Add($sigVal)
                    }
                    if ($checked -ge 2) { break }
                }
            }
        }
    }

    # Samodzielne linie "Imię Nazwisko" w stopce końcowej LUB bezpośrednio przy danych kontaktowych/nagłówku UI w całym wątku
    $standaloneNameRegex = [regex]::new('^([\p{Lu}][\p{L}-]{2,30}(?:\s+[\p{Lu}][\p{L}-]{2,30}){1,2})$')
    $companyHintRegex = [regex]::new(
        '(?i)\b(?:sp\.?\s*z\s*o\.?\s*o\.?|s\.?\s*a\.?|sp\.?\s*[kj]\.?|s\.?\s*c\.?|spółka|p\.?\s*p\.?\s*h\.?\s*u\.?|f\.?\s*h\.?\s*u\.?|p\.?\s*h\.?\s*u\.?|gmbh|ltd\.?|llc|inc\.?|corp\.?|firma|przedsiębiorstwo|kancelaria|agencja|biuro|studio|zakład|centrum|sklep|serwis|hurtownia|grupa)\b'
    )
    $contactContextRegex = [regex]::new('(?i)(?:^tel\.?\b|^e-?mail\b|@|\+\d{2}|\[(?:PHONE|COMPANY|ADDRESS)\]|ticket\s+filters|przypisany\s+do|zgłoszenie\s+przypisane|otwórz\s+ponownie|klient\s+zgłasza|\d{2}-\d{3}\s+[\p{Lu}])')

    for ($idx = 0; $idx -lt $lines.Length; $idx++) {
        $trimLine = $lines[$idx].Trim()
        if ([string]::IsNullOrWhiteSpace($trimLine) -or $trimLine.Length -gt 60 -or $trimLine -match '[@\d/:.,!?()]') { continue }
        if ($companyHintRegex.IsMatch($trimLine)) { continue }
        $nm = $standaloneNameRegex.Match($trimLine)
        if (-not $nm.Success) { continue }

        $candName = $nm.Groups[1].Value.Trim()
        $words = $candName -split '\s+'
        $allAllowed = $true
        foreach ($w in $words) {
            if ($w.Length -lt 3 -or $stopSet.Contains($w)) { $allAllowed = $false; break }
        }
        if (-not $allAllowed) { continue }

        $isTail = ($idx -ge [Math]::Max(0, $lines.Length - 12))
        $hasContactNeighbor = $false
        if (-not $isTail) {
            for ($k = $idx + 1; $k -le [Math]::Min($lines.Length - 1, $idx + 4); $k++) {
                $nxt = $lines[$k].Trim()
                if ([string]::IsNullOrWhiteSpace($nxt)) { continue }
                if ($contactContextRegex.IsMatch($nxt) -or $nxt -eq $candName -or $nxt.StartsWith($candName + ' ')) {
                    $hasContactNeighbor = $true
                    break
                }
                if ($nxt.Length -gt 40) { break }
            }
        }
        if ($isTail -or $hasContactNeighbor) {
            [void]$fullPhrases.Add($candName)
        }
    }

    if ($fullPhrases.Count -eq 0) { return $Text }

    $candidates = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($phrase in $fullPhrases) {
        if (-not $stopSet.Contains($phrase)) { [void]$candidates.Add($phrase) }
        foreach ($part in ($phrase -split '[\s-]+')) {
            $cleanPart = $part.Trim('.,;:()[]{}<>\"''')
            if ($cleanPart.Length -ge 3 -and -not $stopSet.Contains($cleanPart) -and $cleanPart -match '^[\p{L}]+$') {
                [void]$candidates.Add($cleanPart)
            }
        }
    }

    if ($candidates.Count -eq 0) { return $Text }
    $Context.Stats.Persons = $fullPhrases.Count

    $protected = New-Object System.Collections.Generic.List[string]
    $protectPattern = [regex]::new(
        '(?i)(?:\[[A-Z0-9_]+\]|https?://[^\s<>"{}|\\^\[\]`]+|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|(?<![\p{L}\p{N}_.-])[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\p{L}\p{N}_.-]))'
    )
    $maskedText = $protectPattern.Replace($Text, {
        param($m)
        $idx = $protected.Count
        $protected.Add($m.Value)
        return "<<<PROT_$idx>>>"
    })

    foreach ($cand in ($candidates | Sort-Object { $_.Length } -Descending)) {
        if ($cand -match '[\s-]') {
            $parts = ($cand -split '([\s-]+)') | ForEach-Object {
                if ($_ -match '^[\s-]+$') { '[\s-]+' }
                elseif ($_.Length -ge 3) { ConvertTo-NameInflectionPattern -Token $_ }
                else { [regex]::Escape($_) }
            }
            $corePattern = $parts -join ''
        }
        else {
            $corePattern = ConvertTo-NameInflectionPattern -Token $cand
        }
        $pattern = "(?i)(?<![\p{L}\p{N}_])$corePattern(?![\p{L}\p{N}_])"
        $maskedText = [regex]::Replace($maskedText, $pattern, '[PERSON_NAME]')
    }

    $maskedText = [regex]::Replace($maskedText, '\[PERSON_NAME\](?:[\s-]+\[PERSON_NAME\])+', '[PERSON_NAME]')

    return [regex]::Replace($maskedText, '<<<PROT_(\d+)>>>', {
        param($m)
        return $protected[[int]$m.Groups[1].Value]
    })
}

function Invoke-TechnicalSecretsRedaction {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )
    if ([string]::IsNullOrEmpty($Text)) { return $Text }

    $result = $Text

    # 1. PEM Private Keys
    $pemRegex = [regex]::new('(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----')
    $result = $pemRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[PRIVATE_KEY]'
    })

    # 2. JWT Tokens (eyJ...)
    $jwtRegex = [regex]::new('\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')
    $result = $jwtRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[JWT_TOKEN]'
    })

    # 3. Cloud / Git / Chat / Payment API tokens
    $awsRegex = [regex]::new('\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')
    $result = $awsRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[AWS_ACCESS_KEY]'
    })

    $ghRegex = [regex]::new('\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b')
    $result = $ghRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[GITHUB_TOKEN]'
    })

    $slackRegex = [regex]::new('\bxox[baprs]-[0-9A-Za-z-]{10,}\b')
    $result = $slackRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[SLACK_TOKEN]'
    })

    $stripeRegex = [regex]::new('\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b')
    $result = $stripeRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[STRIPE_KEY]'
    })

    $googleApiRegex = [regex]::new('\bAIza[0-9A-Za-z_-]{33,45}\b')
    $result = $googleApiRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[GOOGLE_API_KEY]'
    })

    $sendgridRegex = [regex]::new('\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b')
    $result = $sendgridRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[SENDGRID_KEY]'
    })

    $botTokenRegex = [regex]::new('\b\d{8,10}:[A-Za-z0-9_-]{35}\b')
    $result = $botTokenRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return '[BOT_TOKEN]'
    })

    # Payment Card Numbers (PCI-DSS, Luhn-validated)
    $cardRegex = [regex]::new('(?<![\d-])(?:\d[ -]?){13,18}\d(?![\d-])')
    $result = $cardRegex.Replace($result, {
        param($m)
        $digits = $m.Value -replace '\D', ''
        if ($digits.Length -lt 13 -or $digits.Length -gt 19) { return $m.Value }
        $sum = 0; $alt = $false
        for ($ci = $digits.Length - 1; $ci -ge 0; $ci--) {
            $n = [int]::Parse($digits[$ci].ToString())
            if ($alt) {
                $n *= 2
                if ($n -gt 9) { $n -= 9 }
            }
            $sum += $n
            $alt = -not $alt
        }
        if (($sum % 10) -eq 0) {
            $Context.Stats.Ids++
            $Context.Stats.CriticalSecrets++
            return '[CARD_NUMBER]'
        }
        return $m.Value
    })

    # 4. Authorization: Bearer / Basic headers
    $authHeaderRegex = [regex]::new('(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{8,})')
    $result = $authHeaderRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return "$($m.Groups[1].Value)[AUTH_TOKEN]"
    })

    # 5. Database / Service URI connection strings with embedded credentials
    $connUriRegex = [regex]::new('(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://)([^:\s/@]+:[^@\s]+)(@)')
    $result = $connUriRegex.Replace($result, {
        param($m)
        $Context.Stats.Secrets++
        $Context.Stats.CriticalSecrets++
        return "$($m.Groups[1].Value)[CREDENTIALS]$($m.Groups[3].Value)"
    })

    # 6. RFC 2047 MIME encoded-words in email headers (e.g. =?UTF-8?Q?...?= / =?UTF-8?B?...?=)
    $mimeEncodedRegex = [regex]::new('(?i)=\?[A-Za-z0-9_-]+\?[QB]\?[^?\s]+\?=(?:\s+=\?[A-Za-z0-9_-]+\?[QB]\?[^?\s]+\?=)*')
    $result = $mimeEncodedRegex.Replace($result, {
        param($m)
        return '[MIME_ENCODED]'
    })

    return $result
}

function Get-LeakRiskAssessment {
    param([Parameter(Mandatory = $true)][hashtable]$Stats)

    $reasons = New-Object System.Collections.Generic.List[string]
    if ($Stats.CriticalSecrets -gt 0) { [void]$reasons.Add('Keys/Tokens/Credentials') }
    if ($Stats.Secrets -gt 0 -and $Stats.CriticalSecrets -eq 0) { [void]$reasons.Add('Passwords/Logins') }
    if ($Stats.Ids -gt 0) { [void]$reasons.Add('National ID / Tax ID') }
    if ($Stats.Persons -gt 0) { [void]$reasons.Add('Person Names') }
    if ($Stats.Companies -gt 0) { [void]$reasons.Add('Company Data') }
    if ($Stats.Emails -gt 0) { [void]$reasons.Add('Emails') }
    if ($Stats.Phones -gt 0) { [void]$reasons.Add('Phone Numbers') }
    if ($Stats.Ips -gt 0) { [void]$reasons.Add('IP Addresses') }
    if ($Stats.Servers -gt 0 -or $Stats.Domains -gt 0) { [void]$reasons.Add('Domains/Hosts') }

    $totalHits = $Stats.CriticalSecrets + $Stats.Secrets + $Stats.Ids + $Stats.Persons +
                 $Stats.Companies + $Stats.Emails + $Stats.Phones + $Stats.Ips + $Stats.Servers + $Stats.Domains

    if ($totalHits -eq 0) {
        return @{ Level = 'LOW'; Reasons = @('No sensitive data detected') }
    }
    if ($Stats.CriticalSecrets -gt 0 -or $Stats.Secrets -gt 0 -or $Stats.PeselCount -gt 0) {
        return @{ Level = 'CRITICAL'; Reasons = @($reasons) }
    }
    if ($Stats.Ids -gt 0 -or $reasons.Count -ge 3) {
        return @{ Level = 'HIGH'; Reasons = @($reasons) }
    }
    return @{ Level = 'MEDIUM'; Reasons = @($reasons) }
}

function Invoke-SocDefang {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [hashtable]$Config = (New-ClipShieldConfig)
    )

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return @{
            Text       = ''
            Mode       = 'Defang'
            Risk       = @{ Level = 'LOW'; Reasons = @('Empty input') }
            Stats      = @{ Urls = 0; Ips = 0; Emails = 0; Domains = 0 }
        }
    }

    $stats = @{ Urls = 0; Ips = 0; Emails = 0; Domains = 0 }
    $fileExtSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ext in $Config.FileExtensions) { [void]$fileExtSet.Add($ext) }

    $tldSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $Config.KnownTlds) { [void]$tldSet.Add($t) }

    $result = $Text

    # 1. Defang protocol schemes
    $protoRegex = [regex]::new('(?i)\b(https?|ftp)(://)')
    $result = $protoRegex.Replace($result, {
        param($m)
        $stats.Urls++
        $p = $m.Groups[1].Value.ToLowerInvariant()
        $defangedProto = switch ($p) {
            'https' { 'hxxps' }
            'http'  { 'hxxp' }
            'ftp'   { 'fxp' }
            default { $p }
        }
        return "$defangedProto$($m.Groups[2].Value)"
    })

    # 2. Defang valid IPv4 addresses (protect version strings like 8.4.28 or 4.7.650)
    $ipv4Regex = [regex]::new('(?<![\d.a-zA-Z])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])')
    $result = $ipv4Regex.Replace($result, {
        param($m)
        for ($i = 1; $i -le 4; $i++) {
            $seg = $m.Groups[$i].Value
            if ($seg.Length -gt 1 -and $seg.StartsWith('0')) { return $m.Value }
            if ([int]$seg -gt 255) { return $m.Value }
        }
        $stats.Ips++
        return "$($m.Groups[1].Value)[.]$($m.Groups[2].Value)[.]$($m.Groups[3].Value)[.]$($m.Groups[4].Value)"
    })

    # 3. Defang emails (user[@]domain[.]tld)
    $emailRegex = [regex]::new(
        '(?i)(?<![\p{L}\p{N}._%+-])([a-z0-9._%+-]+)@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?![\p{L}\p{N}_-])(?!(?:\.[\p{L}\p{N}]))'
    )
    $result = $emailRegex.Replace($result, {
        param($m)
        $stats.Emails++
        $dom = $m.Groups[2].Value -replace '\.', '[.]'
        return "$($m.Groups[1].Value)[@]$dom"
    })

    # 4. Defang domains (outside file extensions)
    $domainRegex = [regex]::new(
        '(?i)(?<![\p{L}\p{N}_.\[\]@-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![\p{L}\p{N}_-])(?!(?:\.[\p{L}\p{N}]))'
    )
    $result = $domainRegex.Replace($result, {
        param($m)
        $cand = $m.Groups[1].Value
        $parts = $cand.ToLowerInvariant() -split '\.'
        $last = $parts[$parts.Length - 1]
        if ($fileExtSet.Contains($last)) { return $cand }
        $twoPart = if ($parts.Length -ge 3) { "$($parts[$parts.Length - 2]).$last" } else { '' }
        if (-not $tldSet.Contains($last) -and -not ($twoPart -and $tldSet.Contains($twoPart))) {
            return $cand
        }
        $stats.Domains++
        return ($cand -replace '\.', '[.]')
    })

    $total = $stats.Urls + $stats.Ips + $stats.Emails + $stats.Domains
    $risk = if ($total -gt 0) {
        @{ Level = 'HIGH'; Reasons = @('Defanged IOCs (URL/IP/Domain/Email)') }
    }
    else {
        @{ Level = 'LOW'; Reasons = @('No IOCs detected') }
    }

    return @{
        Text  = $result
        Mode  = 'Defang'
        Stats = $stats
        Risk  = $risk
    }
}

function Register-CompanyAliases {
    param(
        [Parameter(Mandatory = $true)][string]$RawCompany,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )

    $genericWords = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = @(
        'bank', 'payments', 'payment', 'digital', 'assets', 'asset', 'europe', 'group', 'studio', 'agencja',
        'brand', 'tech', 'technologies', 'technology', 'solutions', 'services', 'service', 'software', 'systems',
        'system', 'media', 'consulting', 'marketing', 'capital', 'partners', 'holdings', 'holding', 'trading',
        'insurance', 'financial', 'finance', 'investment', 'investments', 'crypto', 'poland', 'polska', 'international',
        'limited', 'company', 'corp', 'corporation', 'enterprise', 'enterprises', 'management', 'network',
        'cloud', 'data', 'design', 'creative', 'club', 'team', 'center', 'centre', 'office', 'home', 'deco',
        'showroom', 'private', 'public', 'electronic', 'money', 'global', 'general', 'national', 'regional',
        'central', 'united', 'kingdom', 'cyprus', 'spółka', 'spolka', 'firma', 'zakład', 'przedsiębiorstwo',
        'biuro', 'kancelaria', 'stowarzyszenie', 'fundacja', 'spółdzielnia', 'new', 'nowa', 'nowy', 'scena',
        'reklamowa', 'reklama', 'lekkie', 'budowa', 'budowlane', 'usługi', 'handel', 'hurtownia', 'sklep',
        'serwis', 'krawiectwo', 'beta', 'alpha', 'alfa', 'demo', 'test', 'example', 'sample', 'client', 'klient'
    )
    foreach ($g in $list) { [void]$genericWords.Add($g) }
    foreach ($cw in $Context.Config.CommonWordStopList) { [void]$genericWords.Add($cw) }

    # Usuń końcową formę prawną z nazwy przed ekstrakcją rdzenia
    $core = $RawCompany -replace '(?i)\b(?:Sp\.?\s*z\s*o\.?\s*o\.?(?:\s+Sp\.?\s*[kjc]\.?)?|Spółka\s+z\s+o\.?\s*o\.?(?:\s+Sp\.?\s*[kjc]\.?)?|S\.?\s*A\.?|Sp\.?\s*k\.?|Sp\.?\s*j\.?|S\.?\s*C\.?|P\.?\s*S\.?\s*A\.?|GmbH|Ltd\.?|LLC|Inc\.?|Corp\.?)\s*$', ''
    $core = $core.Trim(' ', '"', "'", '„', '”', '.', ',', '-', ':')

    foreach ($tok in ($core -split '\s+')) {
        $clean = $tok.Trim(' ', '"', "'", '„', '”', '.', ',', '-', ':', '(', ')')
        if ($clean.Length -ge 4 -and $clean -cmatch '^[A-ZŁŚŻŹĆŃÓ][\p{L}\p{N}-]+$' -and -not $genericWords.Contains($clean)) {
            [void]$Context.CompanyAliases.Add($clean)
        }
    }
}

function Invoke-ClipShieldTransform {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [hashtable]$Config = (New-ClipShieldConfig),
        [ValidateSet('Redact', 'Defang')][string]$Mode = 'Redact',
        [string[]]$KnownNames = @()
    )

    if ($Mode -eq 'Defang') {
        return (Invoke-SocDefang -Text $Text -Config $Config)
    }

    $context = @{
        Config            = $Config
        KnownNames        = $KnownNames
        HostMap           = @{}
        DomainMap         = @{}
        CompanyAliases    = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
        PlDomainCount     = 0
        GlobalDomainCount = 0
        Stats             = @{
            Persons         = 0
            Companies       = 0
            Addresses       = 0
            Servers         = 0
            Emails          = 0
            Domains         = 0
            Ips             = 0
            Phones          = 0
            Tickets         = 0
            Secrets         = 0
            CriticalSecrets = 0
            Ids             = 0
            PeselCount      = 0
        }
    }

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return @{
            Text    = ''
            Mode    = 'Redact'
            Stats   = $context.Stats
            Risk    = @{ Level = 'LOW'; Reasons = @('Empty input') }
            Context = $context
        }
    }

    # Step 0: Remove generic ticket system noise & optional internal notes
    $result = Remove-TicketSystemNoise -Text $Text -Config $Config

    # Step 1: Technical secrets & tokens BEFORE person/email/domain rules (protects connection strings)
    $result = Invoke-TechnicalSecretsRedaction -Text $result -Context $context

    # Step 2: Context-based person names (headers + signatures)
    $result = Invoke-PersonRedaction -Text $result -Context $context

    # Step 3: Custom infrastructure host patterns (configured via config.json / CustomHostSuffixes)
    $hostWhitelistSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($h in $Config.HostWhitelist) { [void]$hostWhitelistSet.Add($h) }

    if ($Config.CustomHostSuffixes -and $Config.CustomHostSuffixes.Count -gt 0) {
        $escapedSuffixes = ($Config.CustomHostSuffixes | ForEach-Object { [regex]::Escape($_.ToLowerInvariant().TrimStart('.')) }) -join '|'
        $customHostRegex = [regex]::new(
            "(?i)(?<![\p{L}\p{N}_.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+?(?:$escapedSuffixes))(?![\p{L}\p{N}_-])(?!(?:\.[\p{L}\p{N}]))"
        )
        $result = $customHostRegex.Replace($result, {
            param($m)
            $fullHost = $m.Groups[1].Value
            if ($hostWhitelistSet.Contains($fullHost)) { return $fullHost }
            return (Get-OrCreateHostToken -HostName $fullHost -Context $context)
        })
    }

    # Step 4: Email addresses (before general domains)
    $emailWhitelistSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $Config.EmailWhitelist) { [void]$emailWhitelistSet.Add($e) }

    $freeEmailSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($fe in $Config.FreeEmailDomains) { [void]$freeEmailSet.Add($fe) }

    $domainWhitelistSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dw in $Config.DomainWhitelist) { [void]$domainWhitelistSet.Add($dw) }
    foreach ($hw in $Config.HostWhitelist) { [void]$domainWhitelistSet.Add($hw) }
    foreach ($cs in $Config.CustomHostSuffixes) { [void]$domainWhitelistSet.Add($cs) }

    $emailRegex = [regex]::new(
        '(?i)(?<![\p{L}\p{N}._%+-])([a-z0-9._%+-]+)@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?![\p{L}\p{N}_-])(?!(?:\.[\p{L}\p{N}]))'
    )
    $result = $emailRegex.Replace($result, {
        param($m)
        $fullEmail = $m.Value
        $domainPart = $m.Groups[2].Value
        $domainLower = $domainPart.ToLowerInvariant()
        $registrable = Get-RegistrableDomain -HostName $domainLower -Config $Config

        if ($emailWhitelistSet.Contains($fullEmail)) { return $fullEmail }

        $context.Stats.Emails++

        if ($domainPart -match '^SERVER\d*\.HOST$') {
            return "contact@$domainPart"
        }

        if ($freeEmailSet.Contains($domainLower) -or $freeEmailSet.Contains($registrable)) {
            if ($Config.FreeEmailMode -eq 'full') {
                $domTok = Get-OrCreateDomainToken -HostName $domainLower -Context $context
                return "user@$domTok"
            }
            return "[USER_EMAIL]@$domainLower"
        }

        if ($domainWhitelistSet.Contains($domainLower) -or $domainWhitelistSet.Contains($registrable)) {
            return "[USER_EMAIL]@$domainLower"
        }

        $mappedDomain = Get-OrCreateDomainToken -HostName $domainLower -Context $context
        if ($mappedDomain.EndsWith('.PL')) { return "kontakt@$mappedDomain" }
        return "contact@$mappedDomain"
    })

    # Step 5: URLs and bare domains (protecting file extensions & technical whitelists)
    $fileExtSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ext in $Config.FileExtensions) { [void]$fileExtSet.Add($ext) }

    $tldSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $Config.KnownTlds) { [void]$tldSet.Add($t) }

    $urlRegex = [regex]::new(
        '(?i)\b((?:https?|ftp|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://(?:\[CREDENTIALS\]@)?)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(:\d{1,5})?(/[^\s<>"{}|\\^\[\]`]*)?'
    )
    $result = $urlRegex.Replace($result, {
        param($m)
        $proto = $m.Groups[1].Value
        $hostName = $m.Groups[2].Value
        $port = $m.Groups[3].Value
        $path = $m.Groups[4].Value

        if ($hostName -match '^(?:SERVER\d*\.HOST|DOMENA\d*\.PL|DOMAIN\d*\.COM)$') { return $m.Value }

        $hostLower = $hostName.ToLowerInvariant()
        $registrable = Get-RegistrableDomain -HostName $hostLower -Config $Config
        if ($domainWhitelistSet.Contains($hostLower) -or $domainWhitelistSet.Contains($registrable)) {
            return $m.Value
        }

        $mappedHost = Get-OrCreateDomainToken -HostName $hostLower -Context $context
        return "$proto$mappedHost$port$path"
    })

    $bareDomainRegex = [regex]::new(
        '(?i)(?<![\p{L}\p{N}_./@-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![\p{L}\p{N}_-])(?!(?:\.[\p{L}\p{N}]))'
    )
    $result = $bareDomainRegex.Replace($result, {
        param($m)
        $candidate = $m.Groups[1].Value
        if ($candidate -match '^(?:SERVER\d*\.HOST|DOMENA\d*\.PL|DOMAIN\d*\.COM)$') { return $candidate }

        $lower = $candidate.ToLowerInvariant()
        $parts = $lower -split '\.'
        $lastPart = $parts[$parts.Length - 1]
        if ($fileExtSet.Contains($lastPart)) { return $candidate }

        $twoPartTld = if ($parts.Length -ge 3) { "$($parts[$parts.Length - 2]).$lastPart" } else { '' }
        if (-not $tldSet.Contains($lastPart) -and -not ($twoPartTld -and $tldSet.Contains($twoPartTld))) {
            return $candidate
        }

        $registrable = Get-RegistrableDomain -HostName $lower -Config $Config
        if ($domainWhitelistSet.Contains($lower) -or $domainWhitelistSet.Contains($registrable) -or
            $freeEmailSet.Contains($lower) -or $freeEmailSet.Contains($registrable)) {
            return $candidate
        }

        return (Get-OrCreateDomainToken -HostName $lower -Context $context)
    })

    # Step 6: IPv4 and IPv6
    $ipv4Regex = [regex]::new('(?<![\d.a-zA-Z])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])')
    $result = $ipv4Regex.Replace($result, {
        param($m)
        for ($i = 1; $i -le 4; $i++) {
            $seg = $m.Groups[$i].Value
            if ($seg.Length -gt 1 -and $seg.StartsWith('0')) { return $m.Value }
            if ([int]$seg -gt 255) { return $m.Value }
        }
        $context.Stats.Ips++
        return '[IP_V4]'
    })

    $ipv6Regex = [regex]::new('(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])')
    $result = $ipv6Regex.Replace($result, {
        param($m)
        $cand = $m.Value
        if ($cand -eq '::' -or $cand -notmatch '[0-9a-fA-F]') { return $cand }
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($cand, [ref]$parsedIp) -and
            $parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            $context.Stats.Ips++
            return '[IP_V6]'
        }
        return $cand
    })

    # Step 7: Custom AlwaysRedactTerms, Ticket IDs, Financial/Gov IDs, Phones, Key-Value Secrets, Entropy, Companies, Addresses
    if ($Config.AlwaysRedactTerms -and $Config.AlwaysRedactTerms.Count -gt 0) {
        foreach ($term in ($Config.AlwaysRedactTerms | Sort-Object { $_.Length } -Descending)) {
            if ([string]::IsNullOrWhiteSpace($term)) { continue }
            $escTerm = [regex]::Escape($term.Trim())
            $termRegex = [regex]::new("(?i)(?<![\p{L}\p{N}_])$escTerm(?![\p{L}\p{N}_])")
            if ($termRegex.IsMatch($result)) {
                $result = $termRegex.Replace($result, {
                    param($m)
                    $context.Stats.Secrets++
                    return '[REDACTED]'
                })
            }
        }
    }

    $ticketRegex = [regex]::new('(?<![A-Z0-9-])[A-Z]{3}-[A-Z0-9]{5}-[A-Z0-9]{3}(?![A-Z0-9])')
    $result = $ticketRegex.Replace($result, {
        param($m)
        $context.Stats.Tickets++
        return '[TICKET_ID]'
    })

    # URL sensitive query IDs (e.g. ?clientID=123456, &userId=987)
    $urlIdRegex = [regex]::new('(?i)([?&](?:client_?id|user_?id|account_?id|customer_?id|tenant_?id|order_?id|id)=)([^&\s]+)')
    $result = $urlIdRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[ID]"
    })

    # Client Panel / Account context (e.g. "w panelu klienta Acme Sp. z o.o. Sp. K. dla...", "Panel Klienta demo-club")
    $panelClientRegex = [regex]::new(
        '(?i)(\b(?:(?:w|z|do|na)\s+)?(?:panel[u]?|kont[ao]|kontem|koncie)\s+klienta\s+)([a-z0-9]+[-_][a-z0-9_-]{2,}|(?-i:[\p{Lu}])[\p{L}\p{N}&.,"\-]{1,30}(?:\s+(?:(?-i:[\p{Lu}])[\p{L}\p{N}&.,"\-]{1,30}|Sp\.?\s*z\s*o\.?\s*o\.?|Sp\.?\s*[kjc]\.?|S\.?\s*A\.?|z|o\.?o\.?)){0,6})(?=\s+(?:dla|w|na|z|do|aby|gdzie|oraz|i|należącego|przypisanych)\b|[,.;:\r\n]|$)'
    )
    $result = $panelClientRegex.Replace($result, {
        param($m)
        $val = $m.Groups[2].Value.Trim()
        if ($val -match '^(?:DOMENA\d*\.PL|DOMAIN\d*\.COM|SERVER\d*\.HOST)$') { return $m.Value }
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[DANE KLIENTA]"
    })

    $nipRegex = [regex]::new(
        '(?i)(\b(?:NIP|VAT(?:\s+ID)?)\b(?:\s*[:#\-]|\s+nr\.?|\s+numer)?\s*(?:PL)?[\s-]*)(?:\d{3}[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}|\d{3}[\s-]?\d{2}[\s-]?\d{2}[\s-]?\d{3})\b'
    )
    $result = $nipRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[TAX_ID]"
    })

    $regonRegex = [regex]::new('(?i)(\bREGON\b(?:\s*[:#\-]|\s+nr\.?|\s+numer)?\s*)(?:\d{9}|\d{14})\b')
    $result = $regonRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[REGON]"
    })

    $krsRegex = [regex]::new('(?i)(\bKRS\b(?:\s*[:#\-]|\s+nr\.?|\s+numer)?\s*)\d{10}\b')
    $result = $krsRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[KRS_ID]"
    })

    $peselRegex = [regex]::new('(?i)(\bPESEL\b(?:\s*[:#\-]|\s+nr\.?|\s+numer)?\s*)\d{11}\b')
    $result = $peselRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        $context.Stats.PeselCount++
        return "$($m.Groups[1].Value)[NATIONAL_ID]"
    })

    # Bank Account Numbers (26-digit PL NRB + International IBAN)
    $bankAccountRegex = [regex]::new('(?<![\dA-Z])(?:PL\s?)?\d{2}(?:\s?\d{4}){6}(?!\d)')
    $result = $bankAccountRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return '[BANK_ACCOUNT]'
    })

    $ibanRegex = [regex]::new('(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){3,7}(?:[ -]?[A-Z0-9]{1,4})?(?![A-Z0-9])')
    $result = $ibanRegex.Replace($result, {
        param($m)
        $compact = $m.Value -replace '[\s-]', ''
        if ($compact.Length -lt 15 -or $compact.Length -gt 34) { return $m.Value }
        $digitsCount = ([regex]::Matches($compact.Substring(2), '\d')).Count
        if ($digitsCount -lt [Math]::Floor(($compact.Length - 2) * 0.55)) { return $m.Value }
        $context.Stats.Ids++
        return '[BANK_ACCOUNT]'
    })

    # Invoice / Proforma / Reference numbers (inline, multiline table labels, and slash doc patterns)
    $docNumRegex = [regex]::new('(?i)(\b(?:Proforma|Faktura|FV|Invoice|Reference|Ref\.?|Transaction\s+ID|Transfer\s+ID|Payment\s+ID)\s*(?:nr\.?|no\.?|#|:)?(?:\s+|\s*\r?\n\s*))[A-Z0-9]+(?:[/-][A-Z0-9]+){1,4}\b')
    $result = $docNumRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[DOC_NUMBER]"
    })

    $slashDocRegex = [regex]::new('\b\d{4,10}/[A-Za-z]{2,8}/(?:19|20)\d{2}\b')
    $result = $slashDocRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return '[DOC_NUMBER]'
    })

    # Currency Amounts (PLN295.20, 295,20 zł, EUR 100.00, $199.99, £50.00, €50)
    $amountRegex = [regex]::new(
        '(?:' +
        '(?i:\b(?:PLN|EUR|USD|GBP|CHF|CZK|SEK|NOK|DKK|CAD|AUD)\s?\d{1,3}(?:[ ,.\xA0]\d{3})*(?:[.,]\d{2})?\b)' +
        '|(?:\b\d{1,3}(?:[ ,\xA0]\d{3})*(?:[.,]\d{2})?\s?(?i:zł|PLN|EUR|USD|GBP|CHF)\b)' +
        '|(?:[€£]\s?\d+(?:[.,]\d{1,2})?\b)' +
        '|(?:\$\s?\d{1,3}(?:,\d{3})*\.\d{2}\b)' +
        ')'
    )
    $result = $amountRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return '[AMOUNT]'
    })

    # ID Documents & Dates of Birth in explicit context
    $idDocRegex = [regex]::new('(?i)(\b(?:dow[oó]d(?:\s+osobisty)?|seria\s+i\s+numer|ID\s*Card|Passport|Paszport)\s*[:#\-]?\s*)[A-Z]{2,3}\s?\d{5,7}\b')
    $result = $idDocRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[ID_DOCUMENT]"
    })

    $dobRegex = [regex]::new('(?i)(\b(?:data\s+urodzenia|date\s+of\s+birth|DOB|ur\.)\s*[:\-]?\s*)(?:\d{2,4}[-./]\d{1,2}[-./]\d{2,4}|[A-Za-z]+\s+\d{1,2},?\s+\d{4})\b')
    $result = $dobRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[DATE_OF_BIRTH]"
    })

    # General Regulatory / Company Registration / License / Reference IDs (No. 11223344, FRN: 556677, no. HE998877, License No. 099/2099)
    $regRefRegex = [regex]::new(
        '(?i)(\b(?:Company\s+No\.?|Reg\.?\s*No\.?|License\s+No\.?|Licence\s+No\.?|Firm\s+Reference|FRN|EORI|LEI|BIC|SWIFT|Sort\s+Code|Reference(?:\s+No\.?)?|Ref\.?|No\.?|Nr\.?)\s*[:#]?\s*)(?=[A-Z0-9/-]*\d[A-Z0-9/-]*\d)(?:[A-Z]{1,4}[-/\s]?)?(?:[A-Z0-9]{2,24}(?:[-/][A-Z0-9]{2,12})+|(?<![A-Z0-9])[A-Z0-9]{4,24})\b'
    )
    $result = $regRefRegex.Replace($result, {
        param($m)
        if ($m.Value -match '\[[A-Z0-9_]+\]') { return $m.Value }
        $context.Stats.Ids++
        return "$($m.Groups[1].Value)[REG_OR_REF_ID]"
    })

    $trackingRegex = [regex]::new('(?<![\d.])\d{14,26}(?![\d.])')
    $result = $trackingRegex.Replace($result, {
        param($m)
        $context.Stats.Ids++
        return '[DOC_OR_TRACKING_ID]'
    })

    $phoneRegex = [regex]::new(
        '(?<![\d+\w])(?:' +
        '\+\d{1,3}(?:[\s-]?\(?\d{1,4}\)?){2,5}' +
        '|(?:\(\d{2}\)\s*\d{3}[\s-]?\d{2}[\s-]?\d{2})' +
        '|(?:[1-9]\d{2}[\s-]\d{3}[\s-]\d{3})' +
        '|(?:0?[1-9]\d[\s-]\d{3}[\s-]\d{2}[\s-]\d{2})' +
        '|(?:[1-9]\d{8})' +
        ')(?![\d-])'
    )
    $result = $phoneRegex.Replace($result, {
        param($m)
        $digitsOnly = $m.Value -replace '\D', ''
        if ($digitsOnly.Length -lt 9 -or $digitsOnly.Length -gt 15) { return $m.Value }
        $context.Stats.Phones++
        return '[PHONE]'
    })

    $secretKey = '(?:has[łl]o|password|pass|pwd|login|identyfikator(?:\s+us[łl]ugi|\s+klienta|\s+konta)?|service\s+id|user\s*id|nazwa\s+u[żz]ytkownika|u[żz]ytkownik|username|secret|api[ _-]?key|access[ _-]?key|token)'
    $secretSuffix = '(?:\s*\([^)\r\n]{1,40}\)|\s+(?:do|dla|for)\s+[\p{L}\p{N}_-]{1,25})?'
    $secretRegex = [regex]::new(
        "(?i)(\b$secretKey$secretSuffix\s*[:=]\s*)(""[^""\r\n]+""|'[^'\r\n]+'|[^\r\n,;]+?(?=\s+\b$secretKey$secretSuffix\s*[:=]|[,;\r\n]|$))"
    )
    $result = $secretRegex.Replace($result, {
        param($m)
        $prefix = $m.Groups[1].Value
        $val = $m.Groups[2].Value.Trim()
        if ($val -match '^\[[A-Z0-9_]+\]$') { return $m.Value }
        $context.Stats.Secrets++
        return "$prefix[REDACTED]"
    })

    # Optional Shannon entropy check on unassigned KEY=VALUE / KEY: VALUE strings >= 20 chars
    if ($Config.EnableEntropyCheck) {
        $entropyAssignRegex = [regex]::new('(?i)(\b[A-Z0-9_]{3,40}\s*[:=]\s*)([^\s"''`,;]{20,128})')
        $result = $entropyAssignRegex.Replace($result, {
            param($m)
            $prefix = $m.Groups[1].Value
            $val = $m.Groups[2].Value
            if ($val -match '^\[[A-Z0-9_]+\]$' -or $val -match '^https?://' -or $val -match '[/\\]' -or
                $val -match '^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$') {
                return $m.Value
            }
            $entropy = Get-ShannonEntropy -InputText $val
            $hasUpper = $val -cmatch '[A-Z]'
            $hasLower = $val -cmatch '[a-z]'
            $hasDigit = $val -match '[0-9]'
            $classCount = ([int]$hasUpper) + ([int]$hasLower) + ([int]$hasDigit)
            if ($entropy -ge 3.8 -and $classCount -ge 2) {
                $context.Stats.Secrets++
                $context.Stats.CriticalSecrets++
                return "$prefix[HIGH_ENTROPY_SECRET]"
            }
            return $m.Value
        })
    }

    # Companies & Addresses (line-level + inline legal names, associations, footer brand lines, aliases, and international/PL addresses)
    $companyLegalRegex = [regex]::new(
        '(?im)^[ \t]*([^\r\n:]{2,80}?\b(?:Sp\.?\s*z\s*o\.?\s*o\.?(?:\s*Sp\.?\s*[kjc]\.?)?|Spółka\s+z\s+o\.?\s*o\.?|S\.?\s*A\.?|Sp\.?\s*k\.?|Sp\.?\s*j\.?|S\.?\s*C\.?|Spółka\s+(?:Cywilna|Akcyjna|Jawna|Komandytowa)|P\.?\s*S\.?\s*A\.?|GmbH|Ltd\.?|Limited|LLC|Inc\.?|Corp\.?|UAB))(?=[ \t]*(?:[,;|(]|$))'
    )
    $result = $companyLegalRegex.Replace($result, {
        param($m)
        Register-CompanyAliases -RawCompany $m.Groups[1].Value -Context $context
        $context.Stats.Companies++
        return '[COMPANY]'
    })

    $leadStopWords = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($lw in @('w', 'z', 'do', 'dla', 'od', 'przez', 'na', 'o', 'u', 'i', 'oraz', 'jako', 'firmy', 'spółki', 'klienta', 'abonenta', 'należącego', 'to', 'by', 'from', 'for', 'of', 'the', 'and', 'either', 'between', 'with')) {
        [void]$leadStopWords.Add($lw)
    }
    $companyInlineRegex = [regex]::new(
        '(?m)((?:["„]?[\p{Lu}][\p{L}\p{N}&.,"\-]{1,30}(?:\s+(?:["„]?[\p{Lu}][\p{L}0-9&.,"\-]{1,30})){0,5})\s+(?i:\b(?:Sp\.?\s*z\s*o\.?\s*o\.?(?:\s+Sp\.?\s*[kjc]\.?)?|Spółka\s+z\s+o\.?\s*o\.?(?:\s+Sp\.?\s*[kjc]\.?)?|S\.?\s*A\.?|Sp\.?\s*k\.?|Sp\.?\s*j\.?|S\.?\s*C\.?|P\.?\s*S\.?\s*A\.?|GmbH|Ltd\.?|Limited|LLC|Inc\.?|Corp\.?|UAB)))(?![\p{L}\p{N}_])'
    )
    $result = $companyInlineRegex.Replace($result, {
        param($m)
        $full = $m.Groups[1].Value
        $words = $full -split '\s+'
        if ($words.Length -ge 2 -and $leadStopWords.Contains($words[0].TrimEnd('.,:'))) {
            $rest = ($words[1..($words.Length - 1)]) -join ' '
            if ($rest -match '^(?i:Sp\.?\s*z|S\.?\s*A\.?|Sp\.?\s*[kjc]\.?|GmbH|Ltd\.?|Limited|LLC|Inc\.?|Corp\.?|UAB)') {
                return $full
            }
            Register-CompanyAliases -RawCompany $rest -Context $context
            $context.Stats.Companies++
            return "$($words[0]) [COMPANY]"
        }
        Register-CompanyAliases -RawCompany $full -Context $context
        $context.Stats.Companies++
        return '[COMPANY]'
    })

    # Capture parenthesized acronyms immediately following [COMPANY], e.g. "[COMPANY] (PDAE)"
    $acronymAfterCompanyRegex = [regex]::new('\[COMPANY\]\s*\(([A-Z]{2,12})\)')
    $result = $acronymAfterCompanyRegex.Replace($result, {
        param($m)
        [void]$context.CompanyAliases.Add($m.Groups[1].Value)
        return '[COMPANY] ([COMPANY])'
    })

    $associationRegex = [regex]::new(
        '(?i)\b(?:Stowarzyszenie|Fundacja|Spółdzielnia)\s+(?:["„][^"”\r\n]{2,60}["”]|[\p{Lu}][\p{L}\p{N}-]{2,}(?:\s+[\p{Lu}][\p{L}\p{N}-]{2,}){0,4})'
    )
    $result = $associationRegex.Replace($result, {
        param($m)
        $context.Stats.Companies++
        return '[COMPANY]'
    })

    $companyPrefixRegex = [regex]::new(
        '(?im)^[ \t]*((?:P\.?\s*P\.?\s*H\.?\s*U\.?|F\.?\s*H\.?\s*U\.?|P\.?\s*H\.?\s*U\.?|F\.?\s*H\.?|P\.?\s*U\.?\s*H\.?)\s+[^\r\n]{2,80})[ \t]*$'
    )
    $result = $companyPrefixRegex.Replace($result, {
        param($m)
        $context.Stats.Companies++
        return '[COMPANY]'
    })

    # Header org after pipe before <email> (e.g. "Do: [PERSON_NAME] | Studio Alfa <kontakt@DOMENA.PL>")
    $headerPipeOrgRegex = [regex]::new('(?im)^([ \t]*(?:Do|To|Od|From|DW|CC)\s*:[^\r\n|<]*\|[ \t]*)([^<\r\n\[]+?)([ \t]*<)')
    $result = $headerPipeOrgRegex.Replace($result, {
        param($m)
        $context.Stats.Companies++
        return "$($m.Groups[1].Value)[COMPANY]$($m.Groups[3].Value)"
    })

    # Footer brand lines with pipe separator next to redacted domain (e.g. "Brand Studio | DOMENA.PL")
    $pipeBrandRegex = [regex]::new('(?m)^[ \t]*([\p{Lu}][\p{L}\p{N}&.\- ]{2,45}?)[ \t]*\|[ \t]*((?:DOMENA\d*\.PL|DOMAIN\d*\.COM))[ \t]*$')
    $result = $pipeBrandRegex.Replace($result, {
        param($m)
        $left = $m.Groups[1].Value.Trim()
        if ($left -match '\[[A-Z0-9_]+\]') { return $m.Value }
        $context.Stats.Companies++
        return "[COMPANY] | $($m.Groups[2].Value)"
    })

    # Footer lines combining an agency/company phrase with [PERSON_NAME] (e.g. "Agencja Reklamowa XYZ [PERSON_NAME]")
    $orgWithPersonRegex = [regex]::new(
        '(?im)^[ \t]*((?:Agencja|Studio|Kancelaria|Biuro|Zakład|Przedsiębiorstwo|Grupa|Showroom|Marketing|Consulting|Solutions)\b[^\r\n\[]{1,55}?)[ \t]+(\[PERSON_NAME\])[ \t]*$'
    )
    $result = $orgWithPersonRegex.Replace($result, {
        param($m)
        $context.Stats.Companies++
        return "[COMPANY] $($m.Groups[2].Value)"
    })

    # International & Polish Address Rules
    # 1) Contextual address labels & phrases ("Registered address: ...", "with registered address ...", "located at ...")
    $addrContextLabelRegex = [regex]::new(
        '(?im)^([ \t]*(?:Registered\s+address|Billing\s+address|Shipping\s+address|Mailing\s+address|Office\s+address|Address|Adres(?:\s+korespondencyjny|\s+zamieszkania|\s+siedziby)?)\s*:\s*)([^\r\n.]{6,140})'
    )
    $result = $addrContextLabelRegex.Replace($result, {
        param($m)
        if ($m.Groups[2].Value.Trim() -eq '[ADDRESS]') { return $m.Value }
        $context.Stats.Addresses++
        return "$($m.Groups[1].Value)[ADDRESS]"
    })

    $addrContextPhraseRegex = [regex]::new(
        '(?i)(\bwith\s+(?:registered\s+)?address(?:\s+at)?\s+|\blocated\s+at\s+|\bsiedzibą\s+(?:pod\s+adresem|w)\s+)([^.;\r\n]{8,130})'
    )
    $result = $addrContextPhraseRegex.Replace($result, {
        param($m)
        if ($m.Groups[2].Value.Trim() -eq '[ADDRESS]') { return $m.Value }
        $context.Stats.Addresses++
        return "$($m.Groups[1].Value)[ADDRESS]"
    })

    # 2) UK postcode address (e.g. "30 Demo Colonnade, London W1A 1AA, United Kingdom")
    $ukAddrRegex = [regex]::new(
        '(?-i:\b(?:\d{1,5}[A-Z]?\s+)?[A-Z][a-zA-Z\s.\-]{2,40},\s*[A-Z][a-zA-Z\s.\-]{2,30}\s+[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}(?:,\s*(?:United Kingdom|UK|England|Scotland|Wales))?)'
    )
    $result = $ukAddrRegex.Replace($result, {
        param($m)
        $context.Stats.Addresses++
        return '[ADDRESS]'
    })

    # 3) US ZIP address (e.g. "123 Main St, New York, NY 10001, USA")
    $usAddrRegex = [regex]::new(
        '(?-i:\b\d{1,5}\s+[A-Z][a-zA-Z0-9\s.,\-]{3,45},\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?(?:,\s*(?:USA|United States))?)'
    )
    $result = $usAddrRegex.Replace($result, {
        param($m)
        $context.Stats.Addresses++
        return '[ADDRESS]'
    })

    # 4) English street addresses (e.g. "10 Baker Street, London")
    $enStreetRegex = [regex]::new(
        '(?-i:\b\d{1,5}[A-Z]?\s+(?:[A-Z][a-zA-Z''\-]+\s+){1,4}(?:Street|St|Road|Rd|Avenue|Ave|Boulevard|Blvd|Lane|Ln|Drive|Dr|Colonnade|Square|Sq|Place|Way|Court|Terrace)\b(?:,\s*[A-Z0-9a-z\s.\-]{2,40}){0,3})'
    )
    $result = $enStreetRegex.Replace($result, {
        param($m)
        $context.Stats.Addresses++
        return '[ADDRESS]'
    })

    # 5) Polish street addresses & postal codes
    $addressLineRegex = [regex]::new(
        '(?im)^[ \t]*(?:(?:ul\.|ulica|al\.|aleja|os\.|osiedle|pl\.|plac)\s+[^\r\n]{3,80}|[^\r\n]{0,50}\b\d{2}-\d{3}\s+[\p{Lu}][\p{L}-]{2,40})[ \t]*$'
    )
    $result = $addressLineRegex.Replace($result, {
        param($m)
        $context.Stats.Addresses++
        return '[ADDRESS]'
    })

    $addressInlineRegex = [regex]::new(
        '(?i)\b(?:ul\.|ulica|al\.|aleja|os\.|osiedle|pl\.|plac)\s+[\p{Lu}][\p{L}\p{N}\s.\-]{2,45}\s+\d+[a-zA-Z0-9]*(?:\s*/\s*[\p{Lu}\p{L}\p{N}-]+|\s+lok\.?\s*[a-zA-Z0-9]+)?(?:\s*[,/]\s*(?:\d{2}-\d{3}\s+)?[\p{Lu}][\p{L}-]{2,30})?'
    )
    $result = $addressInlineRegex.Replace($result, {
        param($m)
        $context.Stats.Addresses++
        return '[ADDRESS]'
    })

    # Propagate unique company aliases & acronyms across the rest of the document (protecting placeholders, URLs & emails)
    if ($context.CompanyAliases.Count -gt 0) {
        $aliasProtected = New-Object System.Collections.Generic.List[string]
        $aliasProtectPattern = [regex]::new(
            '(?i)(?:\[[A-Z0-9_ ]+\]|https?://[^\s<>"{}|\\^\[\]`]+|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})'
        )
        $result = $aliasProtectPattern.Replace($result, {
            param($m)
            $idx = $aliasProtected.Count
            $aliasProtected.Add($m.Value)
            return "<<<CPROT_$idx>>>"
        })

        foreach ($alias in ($context.CompanyAliases | Sort-Object { $_.Length } -Descending)) {
            $escAlias = [regex]::Escape($alias)
            $aliasPat = "(?-i:(?<![\p{L}\p{N}_])$escAlias(?![\p{L}\p{N}_]))"
            $result = [regex]::Replace($result, $aliasPat, '[COMPANY]')
        }

        $result = [regex]::Replace($result, '<<<CPROT_(\d+)>>>', {
            param($m)
            return $aliasProtected[[int]$m.Groups[1].Value]
        })
    }

    $footerLines = $result -split "`n"
    for ($ai = 0; $ai -lt $footerLines.Length - 1; $ai++) {
        if ($footerLines[$ai + 1].Trim() -eq '[ADDRESS]' -and
            $footerLines[$ai].Trim() -match '^[\p{Lu}][\p{L}\s.-]{2,40}\s+\d+[a-zA-Z0-9/]*$' -and
            $footerLines[$ai].Trim() -notmatch '\[') {
            $footerLines[$ai] = '[ADDRESS]'
            $context.Stats.Addresses++
        }
    }
    $footerLimit = [Math]::Max(0, $footerLines.Length - 8)
    for ($fi = $footerLimit; $fi -lt $footerLines.Length; $fi++) {
        $fl = $footerLines[$fi].Trim()
        if ([string]::IsNullOrWhiteSpace($fl)) { continue }
        if ($fl -match '\[[A-Z0-9_]+\]' -or
            $fl -match '(?i)^(?:NIP|PESEL|VAT|KRS|REGON|Account|Numer|Proforma|Faktura|Login|Has[łl]o|Password|Tel|Phone|E-?mail|Od|From|Do|To|Temat|Subject)\b' -or
            $fl -match '[@/:]|DOMENA|SERVER\.HOST|DOMAIN') {
            continue
        }
        $prevIsMarker = ($fi -gt 0 -and $footerLines[$fi - 1].Trim() -match '^\[(?:PERSON_NAME|COMPANY)\]$')
        $nextIsMarker = ($fi + 1 -lt $footerLines.Length -and $footerLines[$fi + 1].Trim() -match '^(?:\[(?:ADDRESS|PHONE|TAX_ID)\]|NIP\b|VAT\b|Tel\b)')
        if (($prevIsMarker -or $nextIsMarker) -and $fl.Length -ge 3 -and $fl.Length -le 70 -and $fl -notmatch '[.?!]$') {
            $footerLines[$fi] = '[COMPANY]'
            $context.Stats.Companies++
        }
    }
    $result = $footerLines -join "`n"

    $context.Stats.Servers = $context.HostMap.Count
    $context.Stats.Domains = $context.DomainMap.Count
    $risk = Get-LeakRiskAssessment -Stats $context.Stats

    return @{
        Text    = $result
        Mode    = 'Redact'
        Stats   = $context.Stats
        Risk    = $risk
        Context = $context
    }
}

function Format-ClipShieldSummary {
    param([Parameter(Mandatory = $true)][hashtable]$Result)

    if ($Result.Mode -eq 'Defang') {
        $s = $Result.Stats
        return "SOC Defang (URLs: $($s.Urls), IPs: $($s.Ips), Emails: $($s.Emails), Domains: $($s.Domains))"
    }

    $s = $Result.Stats
    return "Redacted (Persons: $($s.Persons), Companies: $($s.Companies), Hosts: $($s.Servers), Domains: $($s.Domains), Emails: $($s.Emails), IPs: $($s.Ips), Phones: $($s.Phones), Secrets: $($s.Secrets))"
}

Export-ModuleMember -Function @(
    'New-ClipShieldConfig',
    'Get-ShannonEntropy',
    'Invoke-SocDefang',
    'Invoke-ClipShieldTransform',
    'Format-ClipShieldSummary'
)
