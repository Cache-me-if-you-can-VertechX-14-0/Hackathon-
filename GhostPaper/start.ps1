$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
& "$PSScriptRoot/Start GhostPaper.cmd" @args
exit $LASTEXITCODE
