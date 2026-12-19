#requires -Version 5.1
# Run from Windows PowerShell on an interactive desktop. Only synthetic previews are invoked.
param([Parameter(Mandatory)][string]$BuildDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class PreviewInput {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetWindowLongW(IntPtr h,int index);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint msg,int key,int l);
}
"@
$auto = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]::Descendants
$all = [System.Windows.Automation.Condition]::TrueCondition
$dir = (Resolve-Path -LiteralPath $BuildDirectory).ProviderPath
$elapsed = [Diagnostics.Stopwatch]::StartNew()
$process = Start-Process "$dir\Debug\AuthUI.exe" -ArgumentList '--preview normal' -PassThru
try {
    Start-Sleep -Milliseconds 2300
    $process.Refresh()
    $window = $auto::FromHandle($process.MainWindowHandle)
    $names = $window.FindAll($scope,$all) | ForEach-Object { $_.Current.Name }
    if (!($names -match '^[1-9] 秒后自动拒绝$')) { throw 'Countdown did not advance' }
    if (!$process.WaitForExit(9500) -or $process.ExitCode -ne 1 -or $elapsed.ElapsedMilliseconds -lt 9900) {
        throw 'Unexpected timeout result'
    }
    Write-Output "Passed timeout ($($elapsed.ElapsedMilliseconds) ms)"
} finally {
    if (!$process.HasExited) { $process.Kill() }
}
foreach ($mode in 'normal','hash-mismatch','system','insufficient-level') {
    $process = Start-Process "$dir\Debug\AuthUI.exe" -ArgumentList "--preview $mode" -PassThru
    try {
        for ($i=0; $i -lt 50 -and !$process.MainWindowHandle; $i++) {
            Start-Sleep -Milliseconds 100
            $process.Refresh()
            if ($process.HasExited) { throw "Preview exited early in $mode" }
        }
        Start-Sleep -Milliseconds 500
        $window = $auto::FromHandle($process.MainWindowHandle)
        if ($window.Current.ProcessId -ne $process.Id -or $window.Current.Name -notlike '*授权预览*') {
            throw 'Unexpected preview window'
        }
        # A different desktop app may still have foreground focus. Activate only the
        # verified preview window, leaving the choice of focused control to AuthUI.
        if ($auto::FocusedElement.Current.ProcessId -ne $process.Id) {
            [void][PreviewInput]::SetForegroundWindow($process.MainWindowHandle)
            Start-Sleep -Milliseconds 200
        }
        $focus = $auto::FocusedElement.Current
        if ($focus.ProcessId -ne $process.Id -or $focus.Name -ne '拒绝') { throw 'Unexpected focus' }
        $controls = $window.FindAll($scope,$all)
        $names = @($controls | ForEach-Object { $_.Current.Name })
        if ([PreviewInput]::GetWindowLongW($process.MainWindowHandle,-16) -band 0x30000) {
            throw 'Unexpected minimize or maximize style'
        }
        if (!($names -match '^(10|[1-9]) 秒后自动拒绝$')) { throw 'Missing countdown' }
        $expected = @{
            normal='*手动确认*'
            'hash-mismatch'='*SHA-256*'
            system='*SYSTEM*'
            'insufficient-level'='*权限超出*'
        }
        if (!($names -like $expected[$mode])) { throw "Wrong prompt for $mode" }
        if ($mode -eq 'normal') {
            $details = $controls | Where-Object { $_.Current.Name -eq '启动详情' } | Select-Object -First 1
            $details.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
            Start-Sleep -Milliseconds 450
            $expanded = $window.FindAll($scope,$all) | ForEach-Object { $_.Current.Name }
            if ($expanded -notcontains 'example file.txt') { throw 'Missing argument' }
            [void]$process.CloseMainWindow()
        } elseif ($mode -eq 'system') {
            [void][PreviewInput]::PostMessage($process.MainWindowHandle,256,27,0)
        } else {
            $label = if ($mode -eq 'hash-mismatch') { '拒绝' } else { '允许本次运行' }
            $button = $controls | Where-Object { $_.Current.Name -eq $label } | Select-Object -First 1
            $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        }
        if (!$process.WaitForExit(3000) -or $process.ExitCode -ne 1) { throw "Unsafe preview result for $mode" }
        Write-Output "Passed $mode"
    } finally {
        if (!$process.HasExited) { $process.Kill() }
    }
}
$release = Start-Process "$dir\Release\AuthUI.exe" -ArgumentList '--preview normal' -PassThru
try {
    if (!$release.WaitForExit(3000) -or $release.ExitCode -ne 1) { throw 'Release accepted preview' }
    Write-Output 'Release rejected preview'
} finally {
    if (!$release.HasExited) { $release.Kill() }
}
