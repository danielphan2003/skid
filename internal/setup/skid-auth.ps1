# Native Windows PowerShell OIDC credential helper for skid.
# Supports Windows PowerShell 5.1 and PowerShell 7+ with zero external dependencies.
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [ValidateSet('login', 'token', 'serve')]
  [string]$Command,
  [string]$Upstream = '',
  [string]$Listen = '127.0.0.1:8318',
  [string]$KeyFile = '',
  [switch]$ForceRefresh
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$configDir = Join-Path $HOME '.config\skid'
$tokenFile = Join-Path $configDir 'oidc-tokens.json'
$accessTokenFile = Join-Path $configDir 'oidc-access-token'
$machineFile = Join-Path $configDir 'machine.json'
$proxyLogFile = Join-Path $configDir 'skid-auth-proxy.log'
$proxyLogMaxBytes = 1048576

function Write-ProxyLog([string]$Message) {
  $line = "$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) skid-auth: $Message"
  try {
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    if ((Test-Path -LiteralPath $proxyLogFile) -and (Get-Item -LiteralPath $proxyLogFile).Length -ge $proxyLogMaxBytes) {
      Move-Item -Force -LiteralPath $proxyLogFile -Destination "$proxyLogFile.1"
    }
    [IO.File]::AppendAllText($proxyLogFile, $line + "`n", (New-Object Text.UTF8Encoding $false))
  } catch {}
  try { [Console]::Error.WriteLine("skid-auth: $Message") } catch {}
}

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
  $tmp = "$Path.$PID.$([Guid]::NewGuid().ToString('N').Substring(0, 8)).tmp"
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
  $bearer = if ($Data.PSObject.Properties['device_key'] -and $Data.device_key) {
    [string]$Data.device_key
  } elseif ($Data.PSObject.Properties['access_token'] -and $Data.access_token) {
    [string]$Data.access_token
  } else {
    ''
  }
  if ($bearer) {
    Write-PrivateText $accessTokenFile ($bearer + "`n")
  }
}

function Show-AuthNotification([string]$Title, [string]$Body) {
  Write-ProxyLog "$Title - $Body"
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return }
  $aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
  try {
    $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $tEsc = [Security.SecurityElement]::Escape($Title)
    $bEsc = [Security.SecurityElement]::Escape($Body)
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$tEsc</text><text id='2'>$bEsc</text></binding></visual></toast>")
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid).Show($toast)
  } catch {
    Write-ProxyLog "toast notification failed: $($_.Exception.Message)"
  }
}

function Get-LoginCommand([string]$BaseUrl) {
  $sp = if ($PSCommandPath) { $PSCommandPath } else { Join-Path $configDir 'skid\skid-auth.ps1' }
  $escaped = $sp.Replace("'", "''")
  return "& '$escaped' login -Upstream $BaseUrl"
}

function Get-MachinePayload {
  $payload = @{}
  if (Test-Path -LiteralPath $machineFile) {
    try {
      $m = [IO.File]::ReadAllText($machineFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
      if ($m.PSObject.Properties['id'] -and $m.id) { $payload['id'] = [string]$m.id }
      if ($m.PSObject.Properties['label'] -and $m.label) { $payload['label'] = [string]$m.label }
      if ($m.PSObject.Properties['os'] -and $m.os) { $payload['os'] = [string]$m.os }
      if ($m.PSObject.Properties['kind'] -and $m.kind) { $payload['kind'] = [string]$m.kind }
    } catch {}
  }
  if (-not $payload.ContainsKey('label') -and $env:COMPUTERNAME) {
    $payload['label'] = [string]$env:COMPUTERNAME
  }
  if (-not $payload.ContainsKey('os')) {
    $payload['os'] = [string][Environment]::OSVersion.VersionString
  }
  return $payload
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

  # Complete the PKCE authorization-code exchange on the server so it mints a
  # persistent, revocable per-machine skid key directly without storing Kanidm
  # refresh tokens or allowing loopback proxies to mint keys.
  $deviceResp = $null
  $unsupportedEndpoint = $false
  try {
    $payload = Get-MachinePayload
    $payload['code'] = $code
    $payload['code_verifier'] = $verifier
    $payload['redirect_uri'] = $redirectUri
    $exchangeBody = $payload | ConvertTo-Json -Compress
    $irmOpts = @{
      Method      = 'Post'
      TimeoutSec  = 15
      Uri         = "$BaseUrl/v1/skid/auth/oidc/cli-key"
      ContentType = 'application/json'
      Body        = $exchangeBody
    }
    if ((Get-Command Invoke-RestMethod).Parameters.ContainsKey('MaximumRedirection')) {
      $irmOpts.MaximumRedirection = 0
    }
    $deviceResp = Invoke-RestMethod @irmOpts
  } catch {
    $status = 0
    $detail = ''
    if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
      try { $status = [int]$_.Exception.Response.StatusCode } catch {}
      try {
        $s = $_.Exception.Response.GetResponseStream()
        if ($s) {
          $sr = New-Object IO.StreamReader($s, [Text.Encoding]::UTF8)
          $detail = $sr.ReadToEnd()
          $sr.Dispose()
        }
      } catch {}
    }
    if (-not $detail -and $_.ErrorDetails -and $_.ErrorDetails.Message) {
      $detail = [string]$_.ErrorDetails.Message
    }
    if ($status -eq 404) {
      $unsupportedEndpoint = $true
    } else {
      $msg = $_.Exception.Message
      if ($detail) {
        $trimmed = $detail.Trim()
        try {
          $errObj = $trimmed | ConvertFrom-Json
          if ($errObj.PSObject.Properties['error'] -and $errObj.error -is [string]) {
            $msg = $errObj.error
          } else {
            $msg = $trimmed.Substring(0, [Math]::Min($trimmed.Length, 300))
          }
        } catch {
          $msg = $trimmed.Substring(0, [Math]::Min($trimmed.Length, 300))
        }
      }
      throw "skid-auth: failed to mint persistent CLI key (HTTP $status): $msg"
    }
  }
  $tokenMutexName = Get-TokenMutexName $tokenFile
  if (-not $unsupportedEndpoint) {
    $secret = if ($deviceResp -and $deviceResp.PSObject.Properties['secret'] -and $deviceResp.secret -is [string]) { [string]$deviceResp.secret } else { '' }
    if (-not $secret.StartsWith('sk-skid-u-')) {
      throw 'skid-auth: server returned malformed CLI key response'
    }
    $keyId = if ($deviceResp.PSObject.Properties['key'] -and $deviceResp.key -and $deviceResp.key.PSObject.Properties['id']) { [string]$deviceResp.key.id } else { '' }
    $m = New-Object System.Threading.Mutex ($false, $tokenMutexName)
    $acq = $false
    try {
      try { $acq = $m.WaitOne([TimeSpan]::FromSeconds(30)) } catch [System.Threading.AbandonedMutexException] { $acq = $true }
      if (-not $acq) {
        throw 'skid-auth: timed out waiting for token lock'
      }
      Save-Tokens ([pscustomobject]@{
        auth_mode  = 'device_key'
        upstream   = $BaseUrl
        key_id     = $keyId
        device_key = $secret
      })
    } finally {
      if ($acq) { try { $m.ReleaseMutex() } catch {} }
      $m.Dispose()
    }
    [Console]::Error.WriteLine("skid-auth: signed in and saved persistent device key ($keyId) to $tokenFile. Revoke anytime at $BaseUrl/management.html#/account")
    return
  }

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
  $m = New-Object System.Threading.Mutex ($false, $tokenMutexName)
  $acq = $false
  try {
    try { $acq = $m.WaitOne([TimeSpan]::FromSeconds(30)) } catch [System.Threading.AbandonedMutexException] { $acq = $true }
    if (-not $acq) {
      throw 'skid-auth: timed out waiting for token lock'
    }
    Save-Tokens ([pscustomobject]@{
      upstream       = $BaseUrl
      issuer         = $issuer
      client_id      = [string]$cfg.cli_client_id
      token_endpoint = [string]$doc.token_endpoint
      access_token   = [string]$tok.access_token
      refresh_token  = $refresh
      expires_at     = $now + $expiresIn
    })
  } finally {
    if ($acq) { try { $m.ReleaseMutex() } catch {} }
    $m.Dispose()
  }
  [Console]::Error.WriteLine("skid-auth: signed in and saved tokens to $tokenFile")
}

function Get-TokenMutexName([string]$Path) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    $norm = ([IO.Path]::GetFullPath($Path)).ToLowerInvariant()
    $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($norm))
    $hex = -join ($hash[0..7] | ForEach-Object { $_.ToString('x2') })
    return "Local\skid-oidc-token-$hex"
  } finally { $sha.Dispose() }
}

function Invoke-WithTokenLock([string]$Path, [scriptblock]$Action) {
  $mutex = New-Object System.Threading.Mutex ($false, (Get-TokenMutexName $Path))
  $acquired = $false
  try {
    try {
      $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds(30))
    } catch [System.Threading.AbandonedMutexException] {
      $acquired = $true
    }
    if (-not $acquired) {
      throw 'skid-auth: timed out waiting for token refresh lock'
    }
    return (& $Action)
  } finally {
    if ($acquired) {
      try { $mutex.ReleaseMutex() } catch {}
    }
    $mutex.Dispose()
  }
}

function Get-ValidToken([switch]$ForceRefresh, [string]$FailedToken = '') {
  return (Invoke-WithTokenLock $tokenFile {
    if (-not (Test-Path -LiteralPath $tokenFile)) {
      throw "skid-auth: not signed in ($tokenFile not found); run 'skid-auth.ps1 login'"
    }
    $data = [IO.File]::ReadAllText($tokenFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
    if ($data.PSObject.Properties['device_key'] -and $data.device_key) {
      return [pscustomobject]@{
        auth_mode    = 'device_key'
        upstream     = if ($data.PSObject.Properties['upstream']) { [string]$data.upstream } else { '' }
        device_key   = [string]$data.device_key
        access_token = [string]$data.device_key
      }
    }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (-not $ForceRefresh -and $data.access_token -and $now -lt ([int64]$data.expires_at - 60)) {
      return $data
    }
    if ($ForceRefresh -and $FailedToken -and $data.access_token -and [string]$data.access_token -cne $FailedToken) {
      return $data
    }
    if (-not $data.refresh_token) {
      if (-not $ForceRefresh -and $data.access_token -and $now -lt [int64]$data.expires_at) {
        return $data
      }
      throw "skid-auth: access token expired and no refresh token available; run 'skid-auth.ps1 login'"
    }
    try {
      $tok = Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri $data.token_endpoint -ContentType 'application/x-www-form-urlencoded' -Body @{
        grant_type    = 'refresh_token'
        client_id     = $data.client_id
        refresh_token = $data.refresh_token
      }
    } catch {
      $status = 0
      if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
        try { $status = [int]$_.Exception.Response.StatusCode } catch {}
      }
      if ($status -eq 400 -or $status -eq 401 -or $_.Exception.Message -match 'invalid_grant|revoked') {
        $up = if ($data.PSObject.Properties['upstream'] -and $data.upstream) { [string]$data.upstream } else { '<skid-url>' }
        $cmd = Get-LoginCommand $up
        Show-AuthNotification 'skid sign-in required' "Session expired. Run: $cmd"
        throw "skid-auth: OIDC refresh token was rejected or revoked (HTTP $status); run '$cmd'"
      }
      throw
    }
    $expiresIn = if ($tok.PSObject.Properties['expires_in'] -and $tok.expires_in) { [int64]$tok.expires_in } else { 300 }
    $data.access_token = [string]$tok.access_token
    if ($tok.PSObject.Properties['refresh_token'] -and $tok.refresh_token) {
      $data.refresh_token = [string]$tok.refresh_token
    }
    $data.expires_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $expiresIn
    Save-Tokens $data
    return $data
  })
}

function Invoke-Token([switch]$Force) {
  $data = Get-ValidToken -ForceRefresh:$Force
  Write-Output $data.access_token
}

function Get-MachineHeaders {
  $headers = @{}
  if (Test-Path -LiteralPath $machineFile) {
    try {
      $m = [IO.File]::ReadAllText($machineFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
      if ($m.PSObject.Properties['id'] -and $m.id) { $headers['X-Skid-Machine-Id'] = [string]$m.id }
      if ($m.PSObject.Properties['label'] -and $m.label) { $headers['X-Skid-Machine'] = [string]$m.label }
      if ($m.PSObject.Properties['os'] -and $m.os) { $headers['X-Skid-OS'] = [string]$m.os }
      if ($m.PSObject.Properties['kind'] -and $m.kind) { $headers['X-Skid-Machine-Kind'] = [string]$m.kind }
    } catch {}
  }
  return $headers
}

function Invoke-Serve([string]$BindAddr, [string]$UpstreamOverride, [string]$StaticKeyFile) {
  if ($StaticKeyFile -and -not $UpstreamOverride) {
    throw 'skid-auth: -Upstream is required with -KeyFile'
  }
  # .NET Framework 4.x caps concurrent HTTP connections per host at 2 by default.
  [System.Net.ServicePointManager]::DefaultConnectionLimit = 64
  Add-Type -AssemblyName System.Net.Http
  $handler = New-Object System.Net.Http.HttpClientHandler
  $handler.AllowAutoRedirect = $false
  $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::None
  $client = New-Object System.Net.Http.HttpClient ($handler)
  $client.Timeout = [TimeSpan]::FromMinutes(10)

  $hopByHop = @(
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailers', 'transfer-encoding', 'upgrade', 'host', 'content-length',
    'authorization', 'x-api-key', 'x-goog-api-key'
  )
  $respSkip = @(
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-length'
  )

  $tokenMutexName = Get-TokenMutexName $tokenFile

  # Share a synchronized state object and locks across a RunspacePool so
  # streaming responses never block /healthz, /quota, or /v1beta/models.
  $shared = [hashtable]::Synchronized(@{
    Client           = $client
    ConfigDir        = $configDir
    TokenFile        = $tokenFile
    AccessTokenFile  = $accessTokenFile
    MachineFile      = $machineFile
    ProxyLogFile     = $proxyLogFile
    ProxyLogMaxBytes = $proxyLogMaxBytes
    UpstreamOverride = $UpstreamOverride
    StaticKeyFile    = $StaticKeyFile
    HopByHop         = $hopByHop
    RespSkip         = $respSkip
    LogLock          = New-Object object
    NotifyLock       = New-Object object
    NotifyState      = [hashtable]::Synchronized(@{ LastAt = [int64]0 })
    SelfPath         = if ($PSCommandPath) { $PSCommandPath } else { Join-Path $configDir 'skid\skid-auth.ps1' }
    TokenMutexName   = $tokenMutexName
  })

  $pool = [runspacefactory]::CreateRunspacePool(1, 32)
  $pool.Open()
  $active = New-Object 'System.Collections.Generic.List[object]'

  $workerScript = {
    param($Ctx, $State)
    $ErrorActionPreference = 'Stop'

    function Write-WorkerLog([string]$Message) {
      $line = "$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) skid-auth: $Message"
      $locked = $false
      try {
        [System.Threading.Monitor]::Enter($State.LogLock)
        $locked = $true
        New-Item -ItemType Directory -Force -Path $State.ConfigDir | Out-Null
        if ((Test-Path -LiteralPath $State.ProxyLogFile) -and (Get-Item -LiteralPath $State.ProxyLogFile).Length -ge $State.ProxyLogMaxBytes) {
          Move-Item -Force -LiteralPath $State.ProxyLogFile -Destination "$($State.ProxyLogFile).1"
        }
        [IO.File]::AppendAllText($State.ProxyLogFile, $line + "`n", (New-Object Text.UTF8Encoding $false))
      } catch {} finally {
        if ($locked) { [System.Threading.Monitor]::Exit($State.LogLock) }
      }
      try { [Console]::Error.WriteLine("skid-auth: $Message") } catch {}
    }

    function Get-WorkerLoginCommand([string]$BaseUrl) {
      $escaped = ([string]$State.SelfPath).Replace("'", "''")
      return "& '$escaped' login -Upstream $BaseUrl"
    }

    function Test-AllowedProxyPath([string]$Method, [string]$RawPath) {
      if ($RawPath -match '%' -or $RawPath -match '\\' -or $RawPath -match '/\.\.(/|$)') { return $false }
      $norm = '/' + $RawPath.Trim('/')
      $m = $Method.ToUpperInvariant()
      if ($m -eq 'OPTIONS') { return $false }
      $exact = @(
        '/quota', '/v1/models', '/v1/responses', '/v1/responses/compact',
        '/backend-api/codex/responses', '/backend-api/codex/responses/compact',
        '/v1beta/models', '/v1beta/interactions',
        '/v1/chat/completions', '/v1/completions',
        '/v1/images/generations', '/v1/images/edits',
        '/v1/audio/speech', '/v1/tts',
        '/v1/messages', '/v1/messages/count_tokens',
        '/coding-agent/v1/models', '/coding-agent/v1/credits',
        '/v4/ai/language-model'
      )
      if ($exact -contains $norm) { return $true }
      if (($norm.StartsWith('/v1/models/') -and $norm.Length -gt 11) -or ($norm.StartsWith('/v1beta/models/') -and $norm.Length -gt 15)) {
        return $true
      }
      return $false
    }

    function Show-WorkerAuthNotification([string]$Title, [string]$Body) {
      $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
      $shouldNotify = $false
      $locked = $false
      try {
        [System.Threading.Monitor]::Enter($State.NotifyLock)
        $locked = $true
        if (($now - [int64]$State.NotifyState.LastAt) -ge 900) {
          $State.NotifyState.LastAt = $now
          $shouldNotify = $true
        }
      } finally {
        if ($locked) { [System.Threading.Monitor]::Exit($State.NotifyLock) }
      }
      if (-not $shouldNotify) { return }
      Write-WorkerLog "$Title - $Body"
      if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return }
      $aumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
      try {
        $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
        $tEsc = [Security.SecurityElement]::Escape($Title)
        $bEsc = [Security.SecurityElement]::Escape($Body)
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$tEsc</text><text id='2'>$bEsc</text></binding></visual></toast>")
        $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid).Show($toast)
      } catch {
        Write-WorkerLog "toast notification failed: $($_.Exception.Message)"
      }
    }

    function Write-WorkerPrivateText([string]$Path, [string]$Text) {
      New-Item -ItemType Directory -Force -Path (Split-Path $Path) | Out-Null
      $tmp = "$Path.$PID.$([Guid]::NewGuid().ToString('N').Substring(0, 8)).tmp"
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

    function Get-WorkerValidToken([switch]$ForceRefresh, [string]$FailedToken = '') {
      $mutex = New-Object System.Threading.Mutex ($false, $State.TokenMutexName)
      $acquired = $false
      try {
        try {
          $acquired = $mutex.WaitOne([TimeSpan]::FromSeconds(30))
        } catch [System.Threading.AbandonedMutexException] {
          $acquired = $true
        }
        if (-not $acquired) {
          throw 'skid-auth: timed out waiting for token refresh lock'
        }
        if (-not (Test-Path -LiteralPath $State.TokenFile)) {
          throw "skid-auth: not signed in ($($State.TokenFile) not found); run 'skid-auth.ps1 login'"
        }
        $data = [IO.File]::ReadAllText($State.TokenFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
        if ($data.PSObject.Properties['device_key'] -and $data.device_key) {
          return [pscustomobject]@{
            auth_mode    = 'device_key'
            upstream     = if ($data.PSObject.Properties['upstream']) { [string]$data.upstream } else { '' }
            device_key   = [string]$data.device_key
            access_token = [string]$data.device_key
          }
        }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if (-not $ForceRefresh -and $data.access_token -and $now -lt ([int64]$data.expires_at - 60)) {
          return $data
        }
        if ($ForceRefresh -and $FailedToken -and $data.access_token -and [string]$data.access_token -cne $FailedToken) {
          return $data
        }
        if (-not $data.refresh_token) {
          if (-not $ForceRefresh -and $data.access_token -and $now -lt [int64]$data.expires_at) {
            return $data
          }
          throw "skid-auth: access token expired and no refresh token available; run 'skid-auth.ps1 login'"
        }
        try {
          $tok = Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri $data.token_endpoint -ContentType 'application/x-www-form-urlencoded' -Body @{
            grant_type    = 'refresh_token'
            client_id     = $data.client_id
            refresh_token = $data.refresh_token
          }
        } catch {
          $status = 0
          if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) {
            try { $status = [int]$_.Exception.Response.StatusCode } catch {}
          }
          if ($status -eq 400 -or $status -eq 401 -or $_.Exception.Message -match 'invalid_grant|revoked') {
            $up = if ($data.PSObject.Properties['upstream'] -and $data.upstream) { [string]$data.upstream } else { '<skid-url>' }
            $cmd = Get-WorkerLoginCommand $up
            Show-WorkerAuthNotification 'skid sign-in required' "Session expired. Run: $cmd"
            throw "skid-auth: OIDC refresh token was rejected or revoked (HTTP $status); run '$cmd'"
          }
          throw
        }
        $expiresIn = if ($tok.PSObject.Properties['expires_in'] -and $tok.expires_in) { [int64]$tok.expires_in } else { 300 }
        $data.access_token = [string]$tok.access_token
        if ($tok.PSObject.Properties['refresh_token'] -and $tok.refresh_token) {
          $data.refresh_token = [string]$tok.refresh_token
        }
        $data.expires_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $expiresIn
        Write-WorkerPrivateText $State.TokenFile (($data | ConvertTo-Json -Depth 8) + "`n")
        if ($data.access_token) {
          Write-WorkerPrivateText $State.AccessTokenFile ($data.access_token + "`n")
        }
        return $data
      } finally {
        if ($acquired) {
          try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
      }
    }

    function Get-WorkerMachineHeaders {
      $headers = @{}
      if (Test-Path -LiteralPath $State.MachineFile) {
        try {
          $m = [IO.File]::ReadAllText($State.MachineFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
          if ($m.PSObject.Properties['id'] -and $m.id) { $headers['X-Skid-Machine-Id'] = [string]$m.id }
          if ($m.PSObject.Properties['label'] -and $m.label) { $headers['X-Skid-Machine'] = [string]$m.label }
          if ($m.PSObject.Properties['os'] -and $m.os) { $headers['X-Skid-OS'] = [string]$m.os }
          if ($m.PSObject.Properties['kind'] -and $m.kind) { $headers['X-Skid-Machine-Kind'] = [string]$m.kind }
        } catch {}
      }
      return $headers
    }

    try {
      if ($Ctx.Request.Url.AbsolutePath -eq '/healthz') {
        $ok = [Text.Encoding]::UTF8.GetBytes("ok`n")
        $Ctx.Response.StatusCode = 200
        $Ctx.Response.ContentType = 'text/plain'
        $Ctx.Response.ContentLength64 = $ok.Length
        $Ctx.Response.OutputStream.Write($ok, 0, $ok.Length)
        $Ctx.Response.Close()
        return
      }

      if (-not (Test-AllowedProxyPath $Ctx.Request.HttpMethod $Ctx.Request.Url.AbsolutePath)) {
        $err = [Text.Encoding]::UTF8.GetBytes('{"error":{"message":"skid-auth: route not allowed"}}')
        $Ctx.Response.StatusCode = 403
        $Ctx.Response.ContentType = 'application/json'
        $Ctx.Response.ContentLength64 = $err.Length
        $Ctx.Response.OutputStream.Write($err, 0, $err.Length)
        $Ctx.Response.Close()
        return
      }

      $bodyBytes = $null
      if ($Ctx.Request.HasEntityBody) {
        $ms = New-Object IO.MemoryStream
        try {
          $Ctx.Request.InputStream.CopyTo($ms)
          $bodyBytes = $ms.ToArray()
        } finally { $ms.Dispose() }
      }

      $machineHeaders = Get-WorkerMachineHeaders
      $resp = $null
      $lastToken = ''
      $isDeviceKey = $false
      for ($attempt = 0; $attempt -lt 2; $attempt++) {
        if ($State.StaticKeyFile) {
          $staticKey = ([IO.File]::ReadAllText($State.StaticKeyFile, (New-Object Text.UTF8Encoding $false))).Trim()
          if (-not $staticKey) { throw "skid-auth: empty key file: $($State.StaticKeyFile)" }
          $accessToken = $staticKey
          $base = $State.UpstreamOverride
        } else {
          $tokData = Get-WorkerValidToken -ForceRefresh:($attempt -eq 1) -FailedToken $lastToken
          $isDeviceKey = ($tokData.PSObject.Properties['device_key'] -and $tokData.device_key)
          $accessToken = [string]$tokData.access_token
          $lastToken = $accessToken
          $base = if ($State.UpstreamOverride) { $State.UpstreamOverride } else { [string]$tokData.upstream }
        }
        if (-not $base) { throw 'skid-auth: no upstream configured' }
        $targetUri = $base.TrimEnd('/') + $Ctx.Request.RawUrl

        $reqMsg = New-Object System.Net.Http.HttpRequestMessage (
          (New-Object System.Net.Http.HttpMethod $Ctx.Request.HttpMethod),
          $targetUri
        )
        if ($null -ne $bodyBytes -and $bodyBytes.Length -gt 0) {
          $reqMsg.Content = New-Object System.Net.Http.ByteArrayContent (,$bodyBytes)
          if ($Ctx.Request.ContentType) {
            $null = $reqMsg.Content.Headers.TryAddWithoutValidation('Content-Type', $Ctx.Request.ContentType)
          }
        }
        foreach ($hk in $Ctx.Request.Headers.AllKeys) {
          if (-not $hk) { continue }
          $hl = $hk.ToLowerInvariant()
          if ($State.HopByHop -contains $hl -or $hl -eq 'content-type') { continue }
          $hv = $Ctx.Request.Headers[$hk]
          if (-not $reqMsg.Headers.TryAddWithoutValidation($hk, $hv) -and $null -ne $reqMsg.Content) {
            $null = $reqMsg.Content.Headers.TryAddWithoutValidation($hk, $hv)
          }
        }
        $null = $reqMsg.Headers.TryAddWithoutValidation('Authorization', "Bearer $accessToken")
        foreach ($mk in $machineHeaders.Keys) {
          $null = $reqMsg.Headers.TryAddWithoutValidation($mk, $machineHeaders[$mk])
        }

        $resp = $State.Client.SendAsync($reqMsg, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if ([int]$resp.StatusCode -eq 401 -and $attempt -eq 0 -and -not $State.StaticKeyFile -and -not $isDeviceKey) {
          $resp.Dispose()
          $reqMsg.Dispose()
          continue
        }
        if ($isDeviceKey -and [int]$resp.StatusCode -eq 401) {
          $up = $base.TrimEnd('/')
          $cmd = Get-WorkerLoginCommand $up
          Show-WorkerAuthNotification 'skid sign-in required' "Device key was rejected. Run: $cmd"
        }
        $reqMsg.Dispose()
        break
      }

      try {
        $Ctx.Response.StatusCode = [int]$resp.StatusCode
        foreach ($h in $resp.Headers) {
          if ($State.RespSkip -contains $h.Key.ToLowerInvariant()) { continue }
          foreach ($v in $h.Value) {
            try { $Ctx.Response.AddHeader($h.Key, $v) } catch {}
          }
        }
        foreach ($h in $resp.Content.Headers) {
          $hl = $h.Key.ToLowerInvariant()
          if ($State.RespSkip -contains $hl) { continue }
          if ($hl -eq 'content-type') {
            $Ctx.Response.ContentType = ($h.Value -join ', ')
          } else {
            foreach ($v in $h.Value) {
              try { $Ctx.Response.AddHeader($h.Key, $v) } catch {}
            }
          }
        }
        $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        try {
          if ($isDeviceKey -and [int]$resp.StatusCode -eq 403) {
            $buf = New-Object IO.MemoryStream
            try {
              $tmp = New-Object byte[] 1024
              while ($buf.Length -lt 4096) {
                $want = [int][Math]::Min($tmp.Length, 4096 - $buf.Length)
                $n = $stream.Read($tmp, 0, $want)
                if ($n -le 0) { break }
                $buf.Write($tmp, 0, $n)
              }
              $bytes = $buf.ToArray()
              if ($bytes.Length -gt 0) {
                $text = [Text.Encoding]::UTF8.GetString($bytes)
                if ($text -match 'API key disabled|OIDC client disabled') {
                  $up = $base.TrimEnd('/')
                  $cmd = Get-WorkerLoginCommand $up
                  Show-WorkerAuthNotification 'skid access denied' "Device key is disabled. Run: $cmd"
                }
                $Ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
              }
            } finally { $buf.Dispose() }
          }
          $stream.CopyTo($Ctx.Response.OutputStream)
        } finally { $stream.Dispose() }
      } finally {
        $resp.Dispose()
        $Ctx.Response.Close()
      }
    } catch {
      Write-WorkerLog "proxy error on $($Ctx.Request.HttpMethod) $($Ctx.Request.Url.AbsolutePath): $($_.Exception.Message)"
      try {
        $errBytes = [Text.Encoding]::UTF8.GetBytes("skid-auth proxy error: $($_.Exception.Message)`n")
        $Ctx.Response.StatusCode = 502
        $Ctx.Response.ContentType = 'text/plain'
        $Ctx.Response.ContentLength64 = $errBytes.Length
        $Ctx.Response.OutputStream.Write($errBytes, 0, $errBytes.Length)
        $Ctx.Response.Close()
      } catch {}
    }
  }

  function Clear-CompletedWorkers {
    for ($i = $active.Count - 1; $i -ge 0; $i--) {
      $job = $active[$i]
      if ($job.Handle.IsCompleted) {
        try { $null = $job.PowerShell.EndInvoke($job.Handle) } catch {}
        try { $job.PowerShell.Dispose() } catch {}
        $active.RemoveAt($i)
      }
    }
  }

  $prefix = "http://$($BindAddr.TrimEnd('/'))/"
  # conhost.exe --headless swallows PowerShell's exit code on Windows, so Task
  # Scheduler's restart policy will not trigger on crash; retry bind/fatal
  # errors in-process with bounded backoff instead.
  $retryDelays = @(1, 2, 5, 10)
  $maxBindAttempts = $retryDelays.Count + 1
  $attemptIdx = 0

  try {
    while ($true) {
      $listener = New-Object Net.HttpListener
      $listener.Prefixes.Add($prefix)
      $startedAt = $null
      try {
        $listener.Start()
        $startedAt = [DateTime]::UtcNow
        $attemptIdx = 0
      } catch {
        $attemptIdx++
        Write-ProxyLog "failed to listen on ${prefix} (attempt $attemptIdx/$maxBindAttempts): $($_.Exception.Message)"
        try { $listener.Close() } catch {}
        if ($attemptIdx -ge $maxBindAttempts) {
          throw
        }
        Start-Sleep -Seconds $retryDelays[$attemptIdx - 1]
        continue
      }
      Write-ProxyLog "proxy listening on $prefix (concurrent pool=32, log: $proxyLogFile)"

      try {
        while ($listener.IsListening) {
          Clear-CompletedWorkers
          $ctx = $listener.GetContext()
          $ps = [powershell]::Create()
          $ps.RunspacePool = $pool
          $null = $ps.AddScript($workerScript).AddArgument($ctx).AddArgument($shared)
          $handle = $ps.BeginInvoke()
          $active.Add([pscustomobject]@{ PowerShell = $ps; Handle = $handle })
        }
        break
      } catch {
        $ranLongEnough = ($null -ne $startedAt) -and (([DateTime]::UtcNow - $startedAt).TotalSeconds -ge 30)
        if ($ranLongEnough) { $attemptIdx = 0 }
        $attemptIdx++
        Write-ProxyLog "proxy fatal error (attempt $attemptIdx/$maxBindAttempts): $($_.Exception.Message)"
        if ($attemptIdx -ge $maxBindAttempts) {
          throw
        }
        Start-Sleep -Seconds $retryDelays[$attemptIdx - 1]
      } finally {
        Write-ProxyLog 'proxy stopping'
        try { $listener.Stop() } catch {}
        try { $listener.Close() } catch {}
      }
    }
  } finally {
    Clear-CompletedWorkers
    foreach ($job in $active) {
      try { $job.PowerShell.Stop() } catch {}
      try { $job.PowerShell.Dispose() } catch {}
    }
    $active.Clear()
    $pool.Close()
    $pool.Dispose()
    $client.Dispose()
  }
}

if ($Command -eq 'login') { Invoke-Login $Upstream }
elseif ($Command -eq 'token') { Invoke-Token -Force:$ForceRefresh }
elseif ($Command -eq 'serve') { Invoke-Serve $Listen $Upstream $KeyFile }
