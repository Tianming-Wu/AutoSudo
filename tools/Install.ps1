#requires -Version 7.4
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory, ParameterSetName='Signed')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Publisher,
    [Parameter(Mandatory, ParameterSetName='Local')][switch]$UnsignedLocalBuild
)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
if ($PSCmdlet.ParameterSetName -eq 'Local' -and !$UnsignedLocalBuild) { throw 'Explicit opt-in required.' }
if (Get-Service -Name AutoSudoService -ErrorAction SilentlyContinue) {
    throw 'Stop and unregister the existing service first. Preserve its rules before upgrading.'
}
$root = [Environment]::GetFolderPath('ProgramFiles')
$target = Join-Path $root 'AutoSudo'
if (Test-Path -LiteralPath $target) { throw "Move the previous installation aside first: $target" }

# Only a newly created directory under the system-managed Program Files tree is used.
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
$stage = [IO.DirectoryInfo]::new((Join-Path $root ("AutoSudo-" + [guid]::NewGuid())))
[IO.FileSystemAclExtensions]::Create($stage, $acl)
foreach ($name in 'AutoSudo','AutoSudoW','AutoSudoSvc','AuthUI','AutoSudoBroker','AutoSudoRuleCli') {
    $dest = Join-Path $stage.FullName "$name.exe"
    # Create a new file with inherited permissions, never copy source ACLs or links.
    $inputFile = [IO.File]::OpenRead((Resolve-Path -LiteralPath (Join-Path $Source "$name.exe")).ProviderPath)
    try {
        $outputFile = [IO.File]::Open($dest, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $inputFile.CopyTo($outputFile) } finally { $outputFile.Dispose() }
    } finally { $inputFile.Dispose() }
    $fileAcl = Get-Acl -LiteralPath $dest
    $fileAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $dest -AclObject $fileAcl
    if (!$UnsignedLocalBuild) {
        $sig = Get-AuthenticodeSignature -LiteralPath $dest
        if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
                $sig.SignerCertificate.PublicKey.ExportSubjectPublicKeyInfo())) -ne $Publisher) {
            throw "Untrusted component: $name.exe. Installation stopped in $stage."
        }
    }
}
[IO.Directory]::Move($stage.FullName, $target)
& (Join-Path $target 'AutoSudo.exe') --install
if ($LASTEXITCODE) { throw "Registration failed. Inspect the installation in $target." }
