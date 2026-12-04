#requires -Version 5.1
<#
.SYNOPSIS
    Unit test suite for ClipShield-DLP Engine.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
Import-Module -Name (Join-Path -Path $repoRoot -ChildPath 'src\ClipShield.Engine.psm1') -Force

$script:Passed = 0
$script:Failed = 0

function Assert-Contains {
    param([string]$Name, [string]$Actual, [string]$ExpectedSub)
    if ($Actual -and $Actual.Contains($ExpectedSub)) { $script:Passed++ }
    else {
        $script:Failed++
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        Write-Host "  Expected substring: '$ExpectedSub'"
        Write-Host "  Actual: $Actual"
    }
}

function Assert-NotContains {
    param([string]$Name, [string]$Actual, [string]$ForbiddenSub)
    if ($Actual -and $Actual.Contains($ForbiddenSub)) {
        $script:Failed++
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        Write-Host "  Forbidden substring: '$ForbiddenSub'"
        Write-Host "  Actual: $Actual"
    }
    else { $script:Passed++ }
}

function Assert-Equal {
    param([string]$Name, $Actual, $Expected)
    if ($Actual -eq $Expected) { $script:Passed++ }
    else {
        $script:Failed++
        Write-Host "[FAIL] $Name" -ForegroundColor Red
        Write-Host "  Expected: '$Expected'"
        Write-Host "  Actual:   '$Actual'"
    }
}

$cfg = New-ClipShieldConfig -ConfigPath (Join-Path -Path $repoRoot -ChildPath 'config.example.json')

# 1. Custom host suffixes & whitelist
$r1 = Invoke-ClipShieldTransform -Config $cfg -Text @"
Nodes: node01.cloud-host.example and db-prod.hosting-node.example, repeated node01.cloud-host.example.
Public endpoints: panel.cloud-host.example, mail.cloud-host.example.
"@
Assert-Contains    'Host 1 -> SERVER.HOST' $r1.Text 'SERVER.HOST'
Assert-Contains    'Host 2 -> SERVER2.HOST' $r1.Text 'SERVER2.HOST'
Assert-Equal       'Host 1 consistency' ([regex]::Matches($r1.Text, '\bSERVER\.HOST\b')).Count 2
Assert-Contains    'Whitelisted panel preserved' $r1.Text 'panel.cloud-host.example'
Assert-Contains    'Whitelisted mail preserved' $r1.Text 'mail.cloud-host.example'
Assert-NotContains 'Host 1 redacted' $r1.Text 'node01.cloud-host.example'

# 2. Domains, URLs, Emails & Technical Whitelist
$r2 = Invoke-ClipShieldTransform -Config $cfg -Text @"
Websites: client-shop.pl, corp.com.pl, https://app.client-shop.pl/admin?view=logs
Global: vendor-app.eu, startup-tool.io, alice@vendor-app.eu, support@example.com, personal@gmail.com.
Diagnostics: PHP 8.4.28, SMTP 451 4.7.650, wp-config.php, index.html, trace.eml, .htaccess, cloudflare.com, php.net.
"@
Assert-Contains    'PL domain 1 -> DOMENA.PL' $r2.Text 'DOMENA.PL'
Assert-Contains    'PL domain 2 -> DOMENA2.PL' $r2.Text 'DOMENA2.PL'
Assert-Contains    'URL path preserved' $r2.Text 'https://DOMENA.PL/admin?view=logs'
Assert-Contains    'Global domain 1 -> DOMAIN.COM' $r2.Text 'DOMAIN.COM'
Assert-Contains    'Global domain 2 -> DOMAIN2.COM' $r2.Text 'DOMAIN2.COM'
Assert-Contains    'Global email -> contact@DOMAIN.COM' $r2.Text 'contact@DOMAIN.COM'
Assert-Contains    'Whitelisted email preserved' $r2.Text 'support@example.com'
Assert-Contains    'Free email keeps domain' $r2.Text '[USER_EMAIL]@gmail.com'
Assert-Contains    'PHP version preserved' $r2.Text 'PHP 8.4.28'
Assert-Contains    'SMTP code preserved' $r2.Text '451 4.7.650'
Assert-Contains    'Filename wp-config.php preserved' $r2.Text 'wp-config.php'
Assert-Contains    'Filename .htaccess preserved' $r2.Text '.htaccess'
Assert-Contains    'Tech whitelist cloudflare.com preserved' $r2.Text 'cloudflare.com'

# 3. Technical Secrets, Tokens, PEM, Connection Strings & Entropy
$fakeJwt   = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.' + 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
$fakeAws   = 'AKIA' + 'IOSFODNN7EXAMPLE'
$fakeGh    = 'ghp_' + '1234567890abcdef' + 'ghijklmnopqrstuvwx'
$fakeSlack = 'xoxb-' + '123456789012-' + '1234567890123-' + 'AbCdEfGhIjKlMnOpQrStUvWx'
$fakePem   = ('-----BEGIN RSA ' + 'PRIVATE KEY-----') + "`nMIIEowIBAAKCAQEAtestkeymaterial1234567890`n" + ('-----END RSA ' + 'PRIVATE KEY-----')
$secretSample = @"
Authorization: Bearer $fakeJwt
AWS_KEY=$fakeAws
GH_TOKEN=$fakeGh
SLACK_BOT=$fakeSlack
DB_URI=postgres://dbadmin:SuperPass99!@db.internal-corp.com:5432/prod
CUSTOM_API_SECRET=Zx9!qL2#mP7`$vK4&wR8@tN5^yB3
Login (service ID): tenant_account_01
$fakePem
"@
$r3 = Invoke-ClipShieldTransform -Config $cfg -Text $secretSample
Assert-Contains    'JWT detected' $r3.Text '[JWT_TOKEN]'
Assert-Contains    'AWS key detected' $r3.Text '[AWS_ACCESS_KEY]'
Assert-Contains    'GitHub token detected' $r3.Text '[GITHUB_TOKEN]'
Assert-Contains    'Slack token detected' $r3.Text '[SLACK_TOKEN]'
Assert-Contains    'Connection URI credentials masked' $r3.Text 'postgres://[CREDENTIALS]@DOMAIN.COM:5432/prod'
Assert-Contains    'High-entropy secret masked' $r3.Text 'CUSTOM_API_SECRET=[HIGH_ENTROPY_SECRET]'
Assert-Contains    'Parenthesized login masked' $r3.Text 'Login (service ID): [REDACTED]'
Assert-Contains    'PEM private key masked' $r3.Text '[PRIVATE_KEY]'
Assert-Equal       'Risk level CRITICAL for secrets' $r3.Risk.Level 'CRITICAL'
Assert-NotContains 'No raw secret leaked' $r3.Text 'SuperPass99'
Assert-NotContains 'No raw AWS key leaked' $r3.Text 'AKIAIOSFODNN7EXAMPLE'

# 4. Person names, Companies, Addresses, IPs, Phones, Tax/National IDs
$r4 = Invoke-ClipShieldTransform -Config $cfg -Text @"
From: Łukasz Kowalski <lukasz@acme-client.pl>
Ticket: ABC-12A45-678 | IPv4: 198.51.100.42 | IPv6: 2001:db8:85a3::8a2e:370:7334
Phone: +48 500 600 700 | NIP: 521-123-45-67 | PESEL: 90010112345
Note for Mr. Łukasz Kowalski regarding his server.
Łukasz Kowalski
Acme Solutions Sp. z o.o.
ul. Przykładowa 10, 00-001 Warsaw
"@
Assert-NotContains 'Person name removed' $r4.Text 'Kowalski'
Assert-Contains    'Person placeholder inserted' $r4.Text '[PERSON_NAME]'
Assert-Contains    'Ticket ID masked' $r4.Text '[TICKET_ID]'
Assert-Contains    'IPv4 masked' $r4.Text '[IP_V4]'
Assert-Contains    'IPv6 masked' $r4.Text '[IP_V6]'
Assert-Contains    'Phone masked' $r4.Text '[PHONE]'
Assert-Contains    'Tax ID masked' $r4.Text 'NIP: [TAX_ID]'
Assert-Contains    'National ID masked' $r4.Text 'PESEL: [NATIONAL_ID]'
Assert-Contains    'Company masked' $r4.Text '[COMPANY]'
Assert-Contains    'Address masked' $r4.Text '[ADDRESS]'
Assert-Equal       'Risk level CRITICAL when PESEL present' $r4.Risk.Level 'CRITICAL'

# 5. SOC Defang Mode
$r5 = Invoke-ClipShieldTransform -Config $cfg -Mode 'Defang' -Text @"
Phishing URL: https://login-verify.evil-domain.com/auth
C2 IP: 203.0.113.55 | Attacker: actor@evil-domain.com
Safe version string: PHP 8.4.28 and file payload.exe
"@
Assert-Contains    'SOC Defang URL protocol' $r5.Text 'hxxps://login-verify[.]evil-domain[.]com/auth'
Assert-Contains    'SOC Defang IPv4' $r5.Text '203[.]0[.]113[.]55'
Assert-Contains    'SOC Defang Email' $r5.Text 'actor[@]evil-domain[.]com'
Assert-Contains    'SOC Defang keeps version string' $r5.Text 'PHP 8.4.28'
Assert-Contains    'SOC Defang keeps filename' $r5.Text 'payload.exe'
Assert-Equal       'SOC Defang risk HIGH' $r5.Risk.Level 'HIGH'

# 6. Risk Assessment LOW on clean text
$r6 = Invoke-ClipShieldTransform -Config $cfg -Text 'System service restarted successfully with exit code 0.'
Assert-Equal       'Clean text risk LOW' $r6.Risk.Level 'LOW'

# 7. System noise filtering
$r7 = Invoke-ClipShieldTransform -Config $cfg -Text @"
2026-12-03 10:00 Ticket transferred to Tier 2 Support
2026-12-03 10:01 SLA level changed to Gold
2026-12-03 10:02 Added tag: incident
Customer reports slow response on app.client-domain.org.
"@
Assert-NotContains 'System noise transferred removed' $r7.Text 'Ticket transferred to'
Assert-NotContains 'System noise SLA removed' $r7.Text 'SLA level changed'
Assert-Contains    'Customer message kept and redacted' $r7.Text 'DOMAIN.COM'

# 8. Complex multi-line tickets, UI panels, financial IDs, MIME headers, inline companies & addresses
$r8 = Invoke-ClipShieldTransform -Config $cfg -Text @"
https://portal.demo-provider.pl/manage.html?clientID=994411
Panel Klienta demo-club-account
proszę o usunięcie usługi w panelu klienta Acme Demo Sp. z o.o. Sp. K. dla następujących domen
Imię i Nazwisko: Marek Testowy
Do: Anna Przykładowa | Studio Alfa <anna@studio-alfa.pl>
Do: Jan Przykładowy - studio-alfa.pl <kontakt@studio-alfa.pl>
Katarzyna Przykładowa
zgłoszenie przypisane do Marek Testowy
Alicja Testowa
dodał notatkę
Ticket XYZ-12345-678-dodatkowy
Client account belongs to DemoCorp Sp. z o.o. (NIP: 123-456-32-18).
W imieniu abonenta Beta Tech Sp. z o.o. Sp. K. przesyłam dyspozycję.
Stowarzyszenie "Nowa Scena Testowa"
Account: 00 1090 0000 0000 0000 0000 0000
Proforma nr 999999/pro/2099 | KRS: 0000000001 | REGON: 123456789 | Tracking: 00000000000000000001
To: =?UTF-8?Q?Piotr_Kodowany?= <piotr@studio-alfa.pl>
Z poważaniem /Best regards
Tomasz Podpisowy
Alfa Brand Studio | studio-alfa.pl
Agencja Reklamowa Alfa Tomasz Podpisowy
tel. 022 722-01-14
Showroom ul. Kwiatowa 15 lok. 4 / Gdańsk
"@
Assert-Contains    'URL clientID masked' $r8.Text '?clientID=[ID]'
Assert-Contains    'Panel account masked as DANE KLIENTA' $r8.Text 'Panel Klienta [DANE KLIENTA]'
Assert-Contains    'Client panel company masked as DANE KLIENTA' $r8.Text 'w panelu klienta [DANE KLIENTA] dla'
Assert-NotContains 'Company name Acme Demo removed' $r8.Text 'Acme Demo'
Assert-Contains    'Pipe brand in footer masked' $r8.Text '[COMPANY] | DOMENA.PL'
Assert-Contains    'Header pipe org masked' $r8.Text 'Do: [PERSON_NAME] | [COMPANY] <kontakt@DOMENA.PL>'
Assert-Contains    'Agency with person in footer masked' $r8.Text '[COMPANY] [PERSON_NAME]'
Assert-NotContains 'Agency brand Alfa removed' $r8.Text 'Agencja Reklamowa Alfa'
Assert-NotContains 'Form name Marek removed' $r8.Text 'Marek'
Assert-NotContains 'Recipient name Anna removed' $r8.Text 'Anna'
Assert-NotContains 'Recipient name with hyphen Jan removed' $r8.Text 'Przykładowy'
Assert-NotContains 'Assignee actor Katarzyna removed' $r8.Text 'Katarzyna'
Assert-NotContains 'Note author Alicja removed' $r8.Text 'Alicja'
Assert-NotContains 'Slash greeting signature Tomasz removed' $r8.Text 'Tomasz'
Assert-Contains    'Ticket ID before hyphen masked' $r8.Text '[TICKET_ID]-dodatkowy'
Assert-NotContains 'Inline company DemoCorp removed' $r8.Text 'DemoCorp'
Assert-NotContains 'Inline Sp. z o.o. Sp. K. removed' $r8.Text 'Beta Tech'
Assert-NotContains 'Association removed' $r8.Text 'Nowa Scena Testowa'
Assert-Contains    'Bank account NRB masked' $r8.Text '[BANK_ACCOUNT]'
Assert-Contains    'Proforma number masked' $r8.Text 'Proforma nr [DOC_NUMBER]'
Assert-Contains    'KRS masked' $r8.Text 'KRS: [KRS_ID]'
Assert-Contains    'REGON masked (not phone)' $r8.Text 'REGON: [REGON]'
Assert-Contains    'Tracking ID masked' $r8.Text '[DOC_OR_TRACKING_ID]'
Assert-Contains    'MIME encoded name masked' $r8.Text '[MIME_ENCODED]'
Assert-NotContains 'MIME encoded Piotr removed' $r8.Text 'Piotr_Kodowany'
Assert-Contains    'Old format landline masked' $r8.Text 'tel. [PHONE]'
Assert-Contains    'Inline street address masked' $r8.Text '[ADDRESS]'
Assert-NotContains 'Street name Kwiatowa removed' $r8.Text 'Kwiatowa'

# 9. AlwaysRedactTerms from local config
$cfgTerms = New-ClipShieldConfig
$cfgTerms.AlwaysRedactTerms = @('SecretAgentName', 'InternalProjectX')
$r9 = Invoke-ClipShieldTransform -Config $cfgTerms -Text 'Assigned to SecretAgentName regarding InternalProjectX.'
Assert-NotContains 'AlwaysRedactTerms person removed' $r9.Text 'SecretAgentName'
Assert-NotContains 'AlwaysRedactTerms project removed' $r9.Text 'InternalProjectX'
Assert-Contains    'AlwaysRedactTerms replaced' $r9.Text '[REDACTED]'

# 10. Financial transfer emails, international addresses, regulatory IDs, PCI cards, API keys & company propagation
$fakeStripe = 'sk_live_' + '1234567890abcdef' + 'ghijklmnop'
$fakeGapi   = 'AIza' + 'SyDummyTestKey1234567890123456789012345'
$r10 = Invoke-ClipShieldTransform -Config $cfg -Text @"
Marek has sent you a transfer
Hi DemoRecipient,
Marek sent you PLN295.20 via a bank transfer from PayFlow.
Sender
Marek
Recipient
DemoRecipient
Reference
777111/pro/2099
Amount
PLN295.20
IBAN: LT12 3250 0123 4567 8901
Card: 4242 4242 4242 4242 | DOB: 1991-05-14 | Passport: AB1234567
STRIPE=$fakeStripe | GAPI=$fakeGapi
No action is required under Electronic Money Regulations 2011.
- Team PayFlow
Services provided by PayFlow Ltd (No. 11223344, FRN: 556677) and PayFlow Digital Assets Europe Ltd (PDAE) (no. HE998877) with registered address Demo Plaza, 99, Test Office, 1000, Limassol, Cyprus. PDAE holds License No. 099/2099.
Registered address: 30 Demo Colonnade, London W1A 1AA, United Kingdom.
Office is at 10 Baker Street, London NW1 6XE, United Kingdom.
"@
Assert-NotContains 'Transfer sender Marek removed' $r10.Text 'Marek'
Assert-NotContains 'Salutation/Recipient DemoRecipient removed' $r10.Text 'DemoRecipient'
Assert-Contains    'Currency PLN295.20 masked' $r10.Text '[AMOUNT]'
Assert-Contains    'Multiline Reference doc masked' $r10.Text '[DOC_NUMBER]'
Assert-Contains    'International IBAN masked' $r10.Text '[BANK_ACCOUNT]'
Assert-Contains    'Luhn credit card masked' $r10.Text '[CARD_NUMBER]'
Assert-Contains    'DOB masked' $r10.Text 'DOB: [DATE_OF_BIRTH]'
Assert-Contains    'Passport masked' $r10.Text 'Passport: [ID_DOCUMENT]'
Assert-Contains    'Stripe key masked' $r10.Text '[STRIPE_KEY]'
Assert-Contains    'Google API key masked' $r10.Text '[GOOGLE_API_KEY]'
Assert-Contains    'Regulations 2011 NOT broken' $r10.Text 'Regulations 2011'
Assert-Contains    'No action NOT broken' $r10.Text 'No action'
Assert-NotContains 'Company PayFlow propagated everywhere' $r10.Text 'PayFlow'
Assert-NotContains 'Company acronym PDAE propagated' $r10.Text 'PDAE'
Assert-NotContains 'UK company No. masked' $r10.Text '11223344'
Assert-NotContains 'FRN masked' $r10.Text '556677'
Assert-NotContains 'Cyprus reg no masked' $r10.Text 'HE998877'
Assert-NotContains 'License No masked' $r10.Text '099/2099'
Assert-NotContains 'Cyprus registered address removed' $r10.Text 'Demo Plaza'
Assert-NotContains 'UK registered address removed' $r10.Text 'Demo Colonnade'
Assert-NotContains 'UK street address removed' $r10.Text 'Baker Street'

Write-Host ""
Write-Host "ClipShield-DLP Tests: PASSED = $($script:Passed), FAILED = $($script:Failed)" -ForegroundColor $(if ($script:Failed -eq 0) { 'Green' } else { 'Red' })
if ($script:Failed -gt 0) { exit 1 }
