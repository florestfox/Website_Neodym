param(
  [int]$Port = 8080,
  [switch]$OpenBrowser
)

$Root = [System.IO.Path]::GetFullPath($PSScriptRoot)
$RootPrefix = $Root.TrimEnd('\') + '\'
$Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
$Listener.Start()

$Url = "http://localhost:$Port/"
Write-Host "Neodym website berjalan di $Url" -ForegroundColor Cyan
Write-Host "Tekan Ctrl+C untuk menghentikan server." -ForegroundColor DarkGray

if ($OpenBrowser) {
  Start-Process $Url
}

$MimeTypes = @{
  ".html" = "text/html; charset=utf-8"
  ".css"  = "text/css; charset=utf-8"
  ".js"   = "application/javascript; charset=utf-8"
  ".json" = "application/json; charset=utf-8"
  ".svg"  = "image/svg+xml"
  ".png"  = "image/png"
  ".jpg"  = "image/jpeg"
  ".ico"  = "image/x-icon"
  ".apk"  = "application/vnd.android.package-archive"
  ".ipa"  = "application/octet-stream"
}

try {
  while ($true) {
    if (-not $Listener.Pending()) {
      Start-Sleep -Milliseconds 50
      continue
    }
    $Client = $Listener.AcceptTcpClient()
    try {
      $Stream = $Client.GetStream()
      $Reader = [System.IO.StreamReader]::new($Stream, [System.Text.Encoding]::ASCII, $false, 1024, $true)
      $RequestLine = $Reader.ReadLine()
      if ([string]::IsNullOrWhiteSpace($RequestLine)) { continue }

      # Baca sisa header HTTP sampai baris kosong
      while ($true) {
        $Line = $Reader.ReadLine()
        if ([string]::IsNullOrEmpty($Line)) { break }
      }

      $Parts = $RequestLine.Split(' ')
      $Method = if ($Parts.Length -ge 1) { $Parts[0].ToUpperInvariant() } else { "GET" }
      $RawUrl = if ($Parts.Length -ge 2) { $Parts[1] } else { "/" }
      $PathOnly = ($RawUrl.Split('?')[0]).TrimStart('/')
      $RelPath = [System.Uri]::UnescapeDataString($PathOnly)
      if ([string]::IsNullOrWhiteSpace($RelPath)) { $RelPath = "index.html" }

      $FullPath = [System.IO.Path]::GetFullPath((Join-Path $Root $RelPath))
      $InsideRoot = $FullPath.StartsWith($RootPrefix, [System.StringComparison]::OrdinalIgnoreCase)

      if (-not $InsideRoot -or -not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
        $Body = [System.Text.Encoding]::UTF8.GetBytes("404 Not Found")
        $Header = "HTTP/1.1 404 Not Found`r`nContent-Type: text/plain; charset=utf-8`r`nContent-Length: $($Body.Length)`r`nConnection: close`r`n`r`n"
        $HeaderBytes = [System.Text.Encoding]::ASCII.GetBytes($Header)
        $Stream.Write($HeaderBytes, 0, $HeaderBytes.Length)
        if ($Method -ne "HEAD") { $Stream.Write($Body, 0, $Body.Length) }
        continue
      }

      $Ext = [System.IO.Path]::GetExtension($FullPath).ToLowerInvariant()
      $ContentType = if ($MimeTypes.ContainsKey($Ext)) { $MimeTypes[$Ext] } else { "application/octet-stream" }
      $FileInfo = Get-Item -LiteralPath $FullPath
      $ExtraHeaders = ""
      if ($Ext -eq ".apk" -or $Ext -eq ".ipa") {
        $FileName = [System.IO.Path]::GetFileName($FullPath)
        $ExtraHeaders = "Content-Disposition: attachment; filename=`"$FileName`"`r`n"
      } elseif ($Ext -eq ".json") {
        $ExtraHeaders = "Access-Control-Allow-Origin: *`r`n"
      }

      $Header = "HTTP/1.1 200 OK`r`nContent-Type: $ContentType`r`n$ExtraHeaders" + "Content-Length: $($FileInfo.Length)`r`nConnection: close`r`n`r`n"
      $HeaderBytes = [System.Text.Encoding]::ASCII.GetBytes($Header)
      $Stream.Write($HeaderBytes, 0, $HeaderBytes.Length)

      if ($Method -ne "HEAD") {
        $FileStream = [System.IO.File]::OpenRead($FullPath)
        try {
          $FileStream.CopyTo($Stream)
        } finally {
          $FileStream.Dispose()
        }
      }
      $Stream.Flush()
    } catch {
      # Abaikan koneksi yang ditutup lebih awal oleh browser
    } finally {
      $Client.Close()
    }
  }
} finally {
  $Listener.Stop()
}
