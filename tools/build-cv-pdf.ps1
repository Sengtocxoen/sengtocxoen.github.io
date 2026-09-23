# Renders index.html to a print-ready PDF via headless Chrome.
#
# The @media print block at the bottom of index.html is tuned so the whole CV
# lands on 2 A4 pages. If you add content, re-run this and check the page count
# it prints at the end -- if it says 3, tighten the print block (or trim copy)
# rather than shipping a 3-page CV.
#
#   pwsh tools/build-cv-pdf.ps1
#
# Page-count reporting needs PyMuPDF (pip install pymupdf); it is optional.

[CmdletBinding()]
param(
    [string]$Out = "Nguyen-Huu-Minh-Sang-CV.pdf"
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $repo 'index.html'
if (-not (Test-Path $src)) { throw "index.html not found at $src" }

$outPath = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $repo $Out }

$chrome = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $chrome) { throw 'No Chrome or Edge found - install one, or render via the "Save as PDF" button on the page.' }

# --virtual-time-budget gives the Google Fonts stylesheet time to land; without
# the webfonts Chrome falls back to a wider face and the CV spills onto page 3.
# Chrome chatters on stderr, so keep ErrorActionPreference off it for this call.
# A throwaway --user-data-dir matters: without it Chrome hands the command line
# to an already-running browser and exits before anything is written, so the
# build "succeeds" against a stale PDF from a previous run.
$profileDir = Join-Path ([System.IO.Path]::GetTempPath()) "cvpdf-$([guid]::NewGuid().ToString('N'))"
$chromeArgs = @(
    '--headless=new', '--disable-gpu', '--no-pdf-header-footer', '--log-level=3',
    "--user-data-dir=$profileDir", '--no-first-run',
    '--run-all-compositor-stages-before-draw', '--virtual-time-budget=10000',
    "--print-to-pdf=$outPath", "file:///$($src -replace '\\','/')"
)
if (Test-Path $outPath) { Remove-Item $outPath -Force }
$ErrorActionPreference = 'Continue'
# Pipe the output: an uncaptured `& chrome` returns while the browser child is
# still writing, and the Test-Path below then fires on a file that is about to
# exist. Draining stdout waits for that child to exit.
$log = (& $chrome @chromeArgs 2>&1 | Out-String).Trim()
$ErrorActionPreference = 'Stop'
Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue
if ($log) { Write-Verbose $log }

if (-not (Test-Path $outPath)) { throw "Chrome did not write $outPath" }

# Optional: Chrome emits a separate font subset per style run (~66 of them here),
# which roughly doubles the file. This pass is lossless - same text, same pixels.
$post = @'
import sys, pymupdf
p = sys.argv[1]
d = pymupdf.open(p)
n = d.page_count
d.save(p + ".tmp", garbage=4, deflate=True, clean=True)
d.close()
import os
if os.path.getsize(p + ".tmp") < os.path.getsize(p):
    os.replace(p + ".tmp", p)
else:
    os.remove(p + ".tmp")
print(f"pages: {n}" + ("  <- expected 2; tighten the @media print block" if n > 2 else ""))
'@
try { python -c $post $outPath } catch { Write-Host 'pages: ? (pip install pymupdf to verify the page count)' }

Write-Host "wrote $outPath ($([math]::Round((Get-Item $outPath).Length / 1KB)) KB)"
