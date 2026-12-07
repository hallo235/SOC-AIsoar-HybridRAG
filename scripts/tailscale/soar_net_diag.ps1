<#
.SYNOPSIS
  Mission 4N.39 read-only tailnet diagnostics for Windows hosts (developer workstation, Windows endpoints).

.DESCRIPTION
  PowerShell equivalent of scripts/tailscale/soar_net_diag.py. Reads docs/infrastructure/tailscale/network_flows.json,
  then for this host's role checks required flows (DNS + TCP + HTTPS /healthz) and verifies must-be-denied flows are
  closed. Never runs `tailscale up/set/login`, never changes firewall, DNS or routes, never prints secrets.

.EXAMPLE
  .\soar_net_diag.ps1 -Role admin -Map @{ 'tag:soar' = 'soar-vm.tailnet-xyz.ts.net'; 'tag:wazuh' = 'wazuh.tailnet-xyz.ts.net' }
.EXAMPLE
  .\soar_net_diag.ps1 -Role windows -Map @{ 'tag:soar' = '100.101.102.103' } -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('soar', 'wazuh', 'waf', 'windows', 'linux', 'admin', 'partner')]
    [string]$Role,
    [hashtable]$Map = @{},
    [string]$FlowsPath = (Join-Path $PSScriptRoot '..\..\docs\infrastructure\tailscale\network_flows.json'),
    [int]$TimeoutMs = 3000,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$identity = @{
    soar = 'tag:soar'; wazuh = 'tag:wazuh'; waf = 'tag:waf'; windows = 'tag:windows-endpoint'
    linux = 'tag:linux-endpoint'; admin = 'group:soar-admins'; partner = 'group:infra-partner'
}[$Role]

function Test-TcpPort {
    param([string]$TargetHost, [int]$Port, [int]$Timeout)
    try {
        $null = [System.Net.Dns]::GetHostAddresses($TargetHost)
    } catch {
        return @{ Dns = $false; Open = $false; Detail = 'DNS failed' }
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($TargetHost, $Port)
        if (-not $task.Wait($Timeout)) { return @{ Dns = $true; Open = $false; Detail = "timeout after $Timeout ms (filtered)" } }
        if ($task.IsFaulted) { return @{ Dns = $true; Open = $false; Detail = 'refused/unreachable' } }
        return @{ Dns = $true; Open = $true; Detail = 'connected' }
    } catch {
        return @{ Dns = $true; Open = $false; Detail = $_.Exception.GetType().Name }
    } finally {
        $client.Dispose()
    }
}

function Get-TailscaleDevice {
    $cli = Get-Command tailscale -ErrorAction SilentlyContinue
    if (-not $cli) { return 'NOT_INSTALLED' }
    try {
        $status = & $cli.Source status --json | ConvertFrom-Json
        $tags = @($status.Self.Tags) -join ','
        return "$($status.BackendState) host=$($status.Self.HostName) tags=$tags"
    } catch {
        return 'UNKNOWN'
    }
}

$flows = Get-Content -Raw -Path $FlowsPath | ConvertFrom-Json
$checks = @()
foreach ($f in $flows.required_flows) {
    if ($f.src -eq $identity) { $checks += [pscustomobject]@{ Kind = 'required'; Dst = $f.dst; Port = [int]$f.port; Why = $f.purpose } }
}
foreach ($f in $flows.must_be_denied) {
    if ($f.src -eq $identity) { $checks += [pscustomobject]@{ Kind = 'denied'; Dst = $f.dst; Port = [int]$f.port; Why = $f.why } }
}

if ($DryRun) { $device = 'n/a (dry-run)' } else { $device = Get-TailscaleDevice }
Write-Output "role=$Role identity=$identity dry_run=$($DryRun.IsPresent) tailscale=$device"

$failed = 0
foreach ($c in $checks) {
    $target = $Map[$c.Dst]
    if (-not $target) { Write-Output ("[SKIPPED] {0,-8} {1}:{2} no -Map entry" -f $c.Kind, $c.Dst, $c.Port); continue }
    if ($DryRun) { Write-Output ("[PLANNED] {0,-8} {1}:{2} -> {3}" -f $c.Kind, $c.Dst, $c.Port, $target); continue }
    $r = Test-TcpPort -TargetHost $target -Port $c.Port -Timeout $TimeoutMs
    if ($c.Kind -eq 'required') {
        $ok = $r.Open
        $extra = ''
        if ($ok -and $c.Port -eq 443) {
            try {
                # TLS is verified by the OS trust store; import the SOAR certificate into it for a self-signed lab cert.
                $resp = Invoke-WebRequest -Uri "https://$target/healthz" -UseBasicParsing -TimeoutSec ([math]::Ceiling($TimeoutMs / 1000))
                $ok = ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300)
                $extra = "https=$($resp.StatusCode) tls_verified"
            } catch {
                $ok = $false
                $extra = "https failed ($($_.Exception.GetType().Name)); trust the SOAR certificate first"
            }
        }
    } else {
        $ok = -not $r.Open
        $extra = 'expected closed'
    }
    if (-not $ok) { $failed++ }
    $label = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Output ("[{0,-7}] {1,-8} {2}:{3} host={4} {5} {6}" -f $label, $c.Kind, $c.Dst, $c.Port, $target, $r.Detail, $extra)
}
if ($failed -gt 0) { Write-Output "RESULT: FAILED ($failed)"; exit 1 }
Write-Output 'RESULT: OK'
exit 0
