#requires -Version 7.4
[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
    [Parameter(Mandatory, ParameterSetName='Inspect')][string]$Certificate,
    [Parameter(Mandatory, ParameterSetName='Sign')][string]$Pfx,
    [Parameter(Mandatory, ParameterSetName='Sign')][string]$Build,
    [Parameter(ParameterSetName='Sign')][string]$TimestampServer
)
$ErrorActionPreference = 'Stop'

function Get-PublisherPin([Security.Cryptography.X509Certificates.X509Certificate2]$Signer) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Signer.PublicKey.ExportSubjectPublicKeyInfo()))
}

if ($PSCmdlet.ParameterSetName -eq 'Inspect') {
    $path = (Resolve-Path -LiteralPath $Certificate).ProviderPath
    if ([IO.Path]::GetExtension($path) -eq '.cer') {
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($path)
    } else {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode') {
            throw 'Expected a trusted embedded signature or a public .cer file.'
        }
        $cert = $signature.SignerCertificate
    }
    Get-PublisherPin $cert
    return
}

$cache = Get-Content -LiteralPath (Join-Path $Build 'CMakeCache.txt') -Raw
if ($cache -notmatch '(?m)^AUTOSUDO_VERIFY_COMPONENT_SIGNATURES:BOOL=ON\r?$' -or
    $cache -notmatch '(?m)^AUTOSUDO_PUBLISHER_SPKI_SHA256:STRING=([0-9a-fA-F]{64})\r?$') {
    throw 'The Release build must have component verification and a configured pin.'
}
$pin = $Matches[1]
$password = Read-Host 'AutoSudo PFX password' -AsSecureString
try {
    $cert = Get-PfxCertificate -LiteralPath $Pfx -Password $password -NoPromptForPassword
    if (!$cert.HasPrivateKey -or (Get-PublisherPin $cert) -ne $pin) {
        throw 'The private key does not match the configured publisher.'
    }
    $options = @{Certificate=$cert; HashAlgorithm='SHA256'}
    if ($TimestampServer) { $options.TimestampServer = $TimestampServer }
    foreach ($name in 'AutoSudo','AutoSudoW','AutoSudoSvc','AuthUI','AutoSudoBroker','AutoSudoRuleCli') {
        $path = Join-Path $Build "Release/$name.exe"
        $result = Set-AuthenticodeSignature -LiteralPath $path @options
        if ($result.Status -ne 'Valid' -or (Get-PublisherPin $result.SignerCertificate) -ne $pin) {
            throw "Signing or verification failed for $name ($($result.Status))."
        }
        Write-Host "Signed $name.exe"
    }
} finally {
    $password.Dispose()
    if ($cert) { $cert.Dispose() }
}
