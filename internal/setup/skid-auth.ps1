# Native Windows PowerShell OIDC credential helper for skid.
# Supports Windows PowerShell 5.1 and PowerShell 7+ with zero external dependencies.
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [ValidateSet('login', 'token')]
  [string]$Command,
  [string]$Upstream = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$configDir = Join-Path $HOME '.config\skid'
$tokenFile = Join-Path $configDir 'oidc-tokens.json'
$accessTokenFile = Join-Path $configDir 'oidc-access-token'

function ConvertTo-Base64Url([byte[]]$Bytes) {
  [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function New-RandomBase64Url([int]$NumBytes) {
  $buf = New-Object byte[] $NumBytes
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
  ConvertTo-Base64Url $buf
}

function Write-PrivateText([string]$Path, [string]$Text) {
  New-Item -ItemType Directory -Force -Path (Split-Path $Path) | Out-Null
  $tmp = "$Path.tmp"
  New-Item -ItemType File -Force -Path $tmp | Out-Null
  if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $null = icacls $tmp /inheritance:r /remove:g '*S-1-5-18' '*S-1-5-32-544' /grant:r "*${me}:(R,W,D)"
    if ($LASTEXITCODE -ne 0) {
      Remove-Item -Force -LiteralPath $tmp
      throw "skid-auth: could not restrict $Path to current user"
    }
  }
  [IO.File]::WriteAllText($tmp, $Text, (New-Object Text.UTF8Encoding $false))
  Move-Item -Force -LiteralPath $tmp -Destination $Path
}

function Save-Tokens($Data) {
  Write-PrivateText $tokenFile (($Data | ConvertTo-Json -Depth 8) + "`n")
  if ($Data.access_token) {
    Write-PrivateText $accessTokenFile ($Data.access_token + "`n")
  }
}

function Invoke-Login([string]$BaseUrl) {
  if (-not $BaseUrl) { throw 'skid-auth: -Upstream is required for login' }
  $BaseUrl = $BaseUrl.TrimEnd('/')
  $cfg = Invoke-RestMethod -TimeoutSec 15 -Uri "$BaseUrl/v1/skid/auth/oidc/config"
  if (-not $cfg.cli_enabled -or -not $cfg.cli_issuer -or -not $cfg.cli_client_id) {
    throw "skid-auth: $BaseUrl does not have OIDC CLI authentication enabled"
  }
  $issuer = $cfg.cli_issuer.TrimEnd('/')
  $doc = Invoke-RestMethod -TimeoutSec 15 -Uri "$issuer/.well-known/openid-configuration"

  $verifier = New-RandomBase64Url 32
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $challenge = ConvertTo-Base64Url ($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))) } finally { $sha.Dispose() }
  $state = New-RandomBase64Url 24

  # Find a free ephemeral port on 127.0.0.1.
  $tcp = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
  $tcp.Start()
  $port = ([Net.IPEndPoint]$tcp.LocalEndpoint).Port
  $tcp.Stop()

  $prefix = "http://127.0.0.1:$port/"
  $redirectUri = "http://127.0.0.1:$port/callback"
  $listener = New-Object Net.HttpListener
  $listener.Prefixes.Add($prefix)
  $listener.Start()

  $q = @(
    "response_type=code"
    "client_id=$([Uri]::EscapeDataString($cfg.cli_client_id))"
    "redirect_uri=$([Uri]::EscapeDataString($redirectUri))"
    "scope=$([Uri]::EscapeDataString('openid profile email groups_name'))"
    "state=$([Uri]::EscapeDataString($state))"
    "code_challenge=$([Uri]::EscapeDataString($challenge))"
    "code_challenge_method=S256"
  ) -join '&'
  $authUrl = "$($doc.authorization_endpoint)?$q"
  [Console]::Error.WriteLine("skid-auth: opening browser for sign-in:`n  $authUrl")
  try { Start-Process $authUrl } catch {}

  $code = $null
  $err = $null
  try {
    while ($true) {
      $ctx = $listener.GetContext()
      if ($ctx.Request.Url.AbsolutePath -ne '/callback') {
        $ctx.Response.StatusCode = 404
        $ctx.Response.Close()
        continue
      }
      $qs = $ctx.Request.QueryString
      if ($qs['state'] -ne $state) { $err = 'state mismatch' }
      elseif ($qs['error']) { $err = $qs['error'] }
      elseif ($qs['code']) { $code = $qs['code'] }
      else { $err = 'missing authorization code' }
      $msg = if ($code) { 'Signed in to skid. You can close this tab.' } else { "Sign-in failed: $err" }
      $bytes = [Text.Encoding]::UTF8.GetBytes("<!doctype html><title>skid</title><p>$msg</p>")
      $ctx.Response.StatusCode = 200
      $ctx.Response.ContentType = 'text/html; charset=utf-8'
      $ctx.Response.ContentLength64 = $bytes.Length
      $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
      $ctx.Response.Close()
      break
    }
  } finally {
    $listener.Stop()
    $listener.Close()
  }

  if ($err) { throw "skid-auth: OIDC sign-in failed: $err" }

  $tok = Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri $doc.token_endpoint -ContentType 'application/x-www-form-urlencoded' -Body @{
    grant_type    = 'authorization_code'
    client_id     = $cfg.cli_client_id
    code          = $code
    redirect_uri  = $redirectUri
    code_verifier = $verifier
  }
  if (-not $tok.access_token) { throw 'skid-auth: token endpoint did not return access_token' }

  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $expiresIn = if ($tok.PSObject.Properties['expires_in'] -and $tok.expires_in) { [int64]$tok.expires_in } else { 300 }
  $refresh = if ($tok.PSObject.Properties['refresh_token'] -and $tok.refresh_token) { [string]$tok.refresh_token } else { '' }
  Save-Tokens ([pscustomobject]@{
    upstream       = $BaseUrl
    issuer         = $issuer
    client_id      = [string]$cfg.cli_client_id
    token_endpoint = [string]$doc.token_endpoint
    access_token   = [string]$tok.access_token
    refresh_token  = $refresh
    expires_at     = $now + $expiresIn
  })
  [Console]::Error.WriteLine("skid-auth: signed in and saved tokens to $tokenFile")
}

function Invoke-Token {
  if (-not (Test-Path -LiteralPath $tokenFile)) {
    throw "skid-auth: not signed in ($tokenFile not found); run 'skid-auth.ps1 login'"
  }
  $data = [IO.File]::ReadAllText($tokenFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if ($data.access_token -and $now -lt ([int64]$data.expires_at - 60)) {
    Write-Output $data.access_token
    return
  }
  if (-not $data.refresh_token) {
    if ($data.access_token -and $now -lt [int64]$data.expires_at) {
      Write-Output $data.access_token
      return
    }
    throw "skid-auth: access token expired and no refresh token available; run 'skid-auth.ps1 login'"
  }
  $tok = Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri $data.token_endpoint -ContentType 'application/x-www-form-urlencoded' -Body @{
    grant_type    = 'refresh_token'
    client_id     = $data.client_id
    refresh_token = $data.refresh_token
  }
  $expiresIn = if ($tok.PSObject.Properties['expires_in'] -and $tok.expires_in) { [int64]$tok.expires_in } else { 300 }
  $data.access_token = [string]$tok.access_token
  if ($tok.PSObject.Properties['refresh_token'] -and $tok.refresh_token) {
    $data.refresh_token = [string]$tok.refresh_token
  }
  $data.expires_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $expiresIn
  Save-Tokens $data
  Write-Output $data.access_token
}

if ($Command -eq 'login') { Invoke-Login $Upstream }
elseif ($Command -eq 'token') { Invoke-Token }
