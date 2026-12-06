#Requires -Version 5.1
<#
.SYNOPSIS
    Builds Share_Manager.ps1 from the parts in src/.

.DESCRIPTION
    Share Manager ships as one script, because users and the updater download a single file.
    The source lives in src/ as numbered parts, each a single #region. This script joins them in
    file name order, with one blank line between parts, and checks the result: it must parse,
    contain only ASCII, and is written with CRLF line endings.

    -Check builds in memory and fails when Share_Manager.ps1 differs from src/ (used by CI).
    -FromScript does the reverse: after Share_Manager.ps1 was edited directly, it writes the
    changes back to the parts. It splits at each part's first line, so keep those lines intact.

.EXAMPLE
    .\scripts\build.ps1
.EXAMPLE
    .\scripts\build.ps1 -Check
.EXAMPLE
    .\scripts\build.ps1 -FromScript
#>
[CmdletBinding(DefaultParameterSetName = 'Build')]
param(
    [Parameter(ParameterSetName = 'Check')][switch]$Check,
    [Parameter(ParameterSetName = 'FromScript')][switch]$FromScript
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sourceFolder = Join-Path $root 'src'
$outputPath = Join-Path $root 'Share_Manager.ps1'
$encoding = New-Object System.Text.UTF8Encoding($false)

function Get-SourcePart {
    $files = @(Get-ChildItem -LiteralPath $sourceFolder -Filter '*.ps1' -File | Sort-Object Name)
    if ($files.Count -eq 0) { throw "No parts found in $sourceFolder." }
    foreach ($file in $files) {
        # Git may check files out with LF; the built script always uses CRLF.
        $text = [IO.File]::ReadAllText($file.FullName).Replace("`r`n", "`n").Replace("`n", "`r`n")
        [PSCustomObject]@{ Name = $file.Name; Path = $file.FullName; Text = $text }
    }
}

function Test-ScriptText {
    param([string]$Text, [string]$Name)
    $problems = @()
    if ($Text -match '[^\x00-\x7F]') {
        $line = ($Text.Substring(0, [regex]::Match($Text, '[^\x00-\x7F]').Index) -split "`n").Count
        $problems += "$Name line ${line}: non-ASCII character (Windows PowerShell 5.1 reads files without a BOM as ANSI)"
    }
    if (-not $Text.EndsWith("`r`n")) { $problems += "${Name}: must end with one line break" }
    elseif ($Text.EndsWith("`r`n`r`n")) { $problems += "${Name}: ends with a blank line" }
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errors)
    foreach ($e in @($errors)) { $problems += "$Name line $($e.Extent.StartLineNumber): $($e.Message)" }
    return $problems
}

function Join-SourcePart {
    param([object[]]$Parts)
    $problems = @()
    foreach ($part in $Parts) { $problems += @(Test-ScriptText -Text $part.Text -Name "src/$($part.Name)") }
    if ($problems.Count) { throw ("Fix these problems first:`n  " + ($problems -join "`n  ")) }
    $text = (@($Parts | ForEach-Object { $_.Text }) -join "`r`n")
    $problems = @(Test-ScriptText -Text $text -Name 'Share_Manager.ps1')
    if ($problems.Count) { throw ("The joined script has problems:`n  " + ($problems -join "`n  ")) }
    return $text
}

$parts = @(Get-SourcePart)

if ($FromScript) {
    $text = [IO.File]::ReadAllText($outputPath)
    $text = $text.Replace("`r`n", "`n").Replace("`n", "`r`n")
    # Find where each part after the header starts: its first line, at the start of a line.
    $starts = @(0)
    for ($i = 1; $i -lt $parts.Count; $i++) {
        $firstLine = ($parts[$i].Text -split "`r`n")[0]
        $found = @([regex]::Matches($text, '(?m)^' + [regex]::Escape($firstLine) + '\r$'))
        if ($found.Count -ne 1) { throw "Share_Manager.ps1 has '$firstLine' $($found.Count) times; it must appear once to mark src/$($parts[$i].Name)." }
        if ($found[0].Index -le $starts[-1]) { throw "src/$($parts[$i].Name) starts before the previous part in Share_Manager.ps1." }
        $starts += $found[0].Index
    }
    $changed = 0
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $end = if ($i + 1 -lt $parts.Count) { $starts[$i + 1] } else { $text.Length }
        $piece = $text.Substring($starts[$i], $end - $starts[$i])
        if ($i + 1 -lt $parts.Count) {
            if (-not $piece.EndsWith("`r`n`r`n")) { throw "Keep one blank line before '$(($parts[$i + 1].Text -split "`r`n")[0])'." }
            $piece = $piece.Substring(0, $piece.Length - 2)
        }
        if ($piece -cne $parts[$i].Text) {
            [IO.File]::WriteAllText($parts[$i].Path, $piece, $encoding)
            Write-Host "Updated src/$($parts[$i].Name)"
            $changed++
        }
    }
    $parts = @(Get-SourcePart)
    [void](Join-SourcePart -Parts $parts)
    Write-Host "src/ matches Share_Manager.ps1 ($changed part(s) updated)." -ForegroundColor Green
    exit 0
}

$built = Join-SourcePart -Parts $parts

if ($Check) {
    $current = if (Test-Path -LiteralPath $outputPath) { [IO.File]::ReadAllText($outputPath).Replace("`r`n", "`n").Replace("`n", "`r`n") } else { '' }
    if ($current -cne $built) {
        Write-Host 'Share_Manager.ps1 does not match src/.' -ForegroundColor Red
        Write-Host '  Changed src/?               run .\scripts\build.ps1' -ForegroundColor Yellow
        Write-Host '  Edited Share_Manager.ps1?   run .\scripts\build.ps1 -FromScript' -ForegroundColor Yellow
        exit 1
    }
    Write-Host "Share_Manager.ps1 matches src/ ($($parts.Count) parts)." -ForegroundColor Green
    exit 0
}

$current = if (Test-Path -LiteralPath $outputPath) { [IO.File]::ReadAllText($outputPath) } else { '' }
if ($current -ceq $built) {
    Write-Host "Share_Manager.ps1 is up to date ($($parts.Count) parts)." -ForegroundColor Green
} else {
    [IO.File]::WriteAllText($outputPath, $built, $encoding)
    Write-Host "Built Share_Manager.ps1 from $($parts.Count) parts." -ForegroundColor Green
}
exit 0
