# Native Windows PowerShell OIDC credential helper for skid.
# Supports Windows PowerShell 5.1 and PowerShell 7+ with zero external dependencies.
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [ValidateSet('login', 'token', 'serve')]
  [string]$Command,
  [string]$Upstream = '',
  [string]$Listen = '127.0.0.1:8318',
  [string]$KeyFile = ''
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

function Get-ValidToken([switch]$ForceRefresh) {
  if (-not (Test-Path -LiteralPath $tokenFile)) {
    throw "skid-auth: not signed in ($tokenFile not found); run 'skid-auth.ps1 login'"
  }
  $data = [IO.File]::ReadAllText($tokenFile, (New-Object Text.UTF8Encoding $false)) | ConvertFrom-Json
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if (-not $ForceRefresh -and $data.access_token -and $now -lt ([int64]$data.expires_at - 60)) {
    return $data
  }
  if (-not $data.refresh_token) {
    if (-not $ForceRefresh -and $data.access_token -and $now -lt [int64]$data.expires_at) {
      return $data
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
  return $data
}

function Invoke-Token {
  $data = Get-ValidToken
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
      Write-ProxyLog "proxy listening on $prefix (log: $proxyLogFile)"

      try {
        while ($listener.IsListening) {
      $ctx = $listener.GetContext()
      try {
        if ($ctx.Request.Url.AbsolutePath -eq '/healthz') {
          $ok = [Text.Encoding]::UTF8.GetBytes("ok`n")
          $ctx.Response.StatusCode = 200
          $ctx.Response.ContentType = 'text/plain'
          $ctx.Response.ContentLength64 = $ok.Length
          $ctx.Response.OutputStream.Write($ok, 0, $ok.Length)
          $ctx.Response.Close()
          continue
        }

        $bodyBytes = $null
        if ($ctx.Request.HasEntityBody) {
          $ms = New-Object IO.MemoryStream
          try {
            $ctx.Request.InputStream.CopyTo($ms)
            $bodyBytes = $ms.ToArray()
          } finally { $ms.Dispose() }
        }

        $machineHeaders = Get-MachineHeaders
        $resp = $null
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
          if ($StaticKeyFile) {
            $staticKey = ([IO.File]::ReadAllText($StaticKeyFile, (New-Object Text.UTF8Encoding $false))).Trim()
            if (-not $staticKey) { throw "skid-auth: empty key file: $StaticKeyFile" }
            $accessToken = $staticKey
            $base = $UpstreamOverride
          } else {
            $tokData = Get-ValidToken -ForceRefresh:($attempt -eq 1)
            $accessToken = [string]$tokData.access_token
            $base = if ($UpstreamOverride) { $UpstreamOverride } else { [string]$tokData.upstream }
          }
          if (-not $base) { throw 'skid-auth: no upstream configured' }
          $targetUri = $base.TrimEnd('/') + $ctx.Request.RawUrl

          $reqMsg = New-Object System.Net.Http.HttpRequestMessage (
            (New-Object System.Net.Http.HttpMethod $ctx.Request.HttpMethod),
            $targetUri
          )
          if ($null -ne $bodyBytes -and $bodyBytes.Length -gt 0) {
            $reqMsg.Content = New-Object System.Net.Http.ByteArrayContent (,$bodyBytes)
            if ($ctx.Request.ContentType) {
              $null = $reqMsg.Content.Headers.TryAddWithoutValidation('Content-Type', $ctx.Request.ContentType)
            }
          }
          foreach ($hk in $ctx.Request.Headers.AllKeys) {
            if (-not $hk) { continue }
            $hl = $hk.ToLowerInvariant()
            if ($hopByHop -contains $hl -or $hl -eq 'content-type') { continue }
            $hv = $ctx.Request.Headers[$hk]
            if (-not $reqMsg.Headers.TryAddWithoutValidation($hk, $hv) -and $null -ne $reqMsg.Content) {
              $null = $reqMsg.Content.Headers.TryAddWithoutValidation($hk, $hv)
            }
          }
          $null = $reqMsg.Headers.TryAddWithoutValidation('Authorization', "Bearer $accessToken")
          foreach ($mk in $machineHeaders.Keys) {
            $null = $reqMsg.Headers.TryAddWithoutValidation($mk, $machineHeaders[$mk])
          }

          $resp = $client.SendAsync($reqMsg, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
          if ([int]$resp.StatusCode -eq 401 -and $attempt -eq 0 -and -not $StaticKeyFile) {
            $resp.Dispose()
            $reqMsg.Dispose()
            continue
          }
          $reqMsg.Dispose()
          break
        }

        try {
          $ctx.Response.StatusCode = [int]$resp.StatusCode
          foreach ($h in $resp.Headers) {
            if ($respSkip -contains $h.Key.ToLowerInvariant()) { continue }
            foreach ($v in $h.Value) {
              try { $ctx.Response.AddHeader($h.Key, $v) } catch {}
            }
          }
          foreach ($h in $resp.Content.Headers) {
            $hl = $h.Key.ToLowerInvariant()
            if ($respSkip -contains $hl) { continue }
            if ($hl -eq 'content-type') {
              $ctx.Response.ContentType = ($h.Value -join ', ')
            } else {
              foreach ($v in $h.Value) {
                try { $ctx.Response.AddHeader($h.Key, $v) } catch {}
              }
            }
          }
          $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
          try {
            $stream.CopyTo($ctx.Response.OutputStream)
          } finally { $stream.Dispose() }
        } finally {
          $resp.Dispose()
          $ctx.Response.Close()
        }
      } catch {
        Write-ProxyLog "proxy error on $($ctx.Request.HttpMethod) $($ctx.Request.Url.AbsolutePath): $($_.Exception.Message)"
        try {
          $errBytes = [Text.Encoding]::UTF8.GetBytes("skid-auth proxy error: $($_.Exception.Message)`n")
          $ctx.Response.StatusCode = 502
          $ctx.Response.ContentType = 'text/plain'
          $ctx.Response.ContentLength64 = $errBytes.Length
          $ctx.Response.OutputStream.Write($errBytes, 0, $errBytes.Length)
          $ctx.Response.Close()
        } catch {}
      }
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
    $client.Dispose()
  }
}

if ($Command -eq 'login') { Invoke-Login $Upstream }
elseif ($Command -eq 'token') { Invoke-Token }
elseif ($Command -eq 'serve') { Invoke-Serve $Listen $Upstream $KeyFile }
