# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Installs the noqtis command, library, header and manual pages from a
# GitHub release of rootcoder007/noqtis, on Windows (x64 or ARM64).
#
#   irm https://github.com/rootcoder007/noqtis/releases/latest/download/install.ps1 | iex
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# What it does, in order, stopping at the first failure:
#   1. picks the archive for this CPU (windows-x86_64 or windows-arm64);
#   2. downloads the release's SHA256SUMS and, when cosign is installed,
#      checks its Sigstore signature: signed by this repository's release
#      workflow for that very tag (without cosign it says so and goes on);
#   3. downloads the archive and checks its SHA-256 against SHA256SUMS;
#   4. checks every path in the archive stays inside its top directory;
#   5. copies bin\, include\, lib\ and share\ into the prefix.
# Nothing from the archive runs before step 3 passes, and nothing is
# installed if any step fails. It never asks for administrator rights.
#
# Environment:
#   NOQTIS_PREFIX   where to install (default: $HOME\.local)
#   NOQTIS_VERSION  a release such as 0.1.1 (default: the latest release)
#   NOQTIS_COSIGN   auto (default): check with cosign when it is installed;
#                   1: require cosign; 0: skip the Sigstore check
#   NOQTIS_BASE     the releases URL (default:
#                   https://github.com/rootcoder007/noqtis/releases); only
#                   https, or http to localhost for testing
#   NOQTIS_RELKEYS  a file of the post-quantum release keys (default: the
#                   two below); for forks and tests
#
# The post-quantum signatures of SHA256SUMS (SHA256SUMS.asc, both release
# keys) are required when a noqtis of 0.3.0 or later is installed to
# check them; on a first install only the classical ones are checked.
#
# Errors are thrown, never `exit`, so that `irm ... | iex` does not close
# the PowerShell window it runs in; run as a file, an error exits non-zero.

function Install-Noqtis {
  $ErrorActionPreference = 'Stop'
  Set-StrictMode -Version 3
  $repo = 'rootcoder007/noqtis'
  $issuer = 'https://token.actions.githubusercontent.com'
  $script:nqCopied = $false

  # In a console the steps are numbered, results are marked and coloured,
  # the archive shows PowerShell's progress bar and a table sums the files
  # up; redirected or with NO_COLOR set every line is plain
  # "noqtis install: ..." text, as it always was.
  $script:nqTty = (-not [Console]::IsErrorRedirected) -and (-not $env:NO_COLOR)
  $script:nqStep = 0
  function Mark([string]$tag, [string]$colour, [string]$m) {
    [Console]::ForegroundColor = $colour
    [Console]::Error.Write($tag)
    [Console]::ResetColor()
    [Console]::Error.WriteLine(" $m")
  }
  function Say([string]$m) {
    if (-not $script:nqTty) { [Console]::Error.WriteLine("noqtis install: $m"); return }
    if ($m -match 'NOT checked|not checked| not the one in ') { Mark '   note' 'Yellow' $m }
    elseif ($m -match ': good| matches ') { Mark '     ok' 'Green' $m }
    else { [Console]::Error.WriteLine("        $m") }
  }
  # Step <title> [plain line]: one of the five steps; the plain line is
  # what is said where there is no console
  function Step([string]$title, [string]$plain = '') {
    $script:nqStep++
    if ($script:nqTty) { Mark "[$($script:nqStep)/5]" 'White' $title }
    elseif ($plain) { Say $plain }
  }
  function Get-Size([string]$path) {
    $b = (Get-Item -LiteralPath $path).Length
    if ($b -ge 1MB) { return ('{0:N1} MiB' -f ($b / 1MB)) }
    if ($b -ge 1KB) { return ('{0:N1} KiB' -f ($b / 1KB)) }
    return "$b B"
  }
  # The logo's motif, the name and the tagline after the file table,
  # then the first commands: 24-bit colour in Windows Terminal or where
  # COLORTERM says so, the same characters uncoloured otherwise. Rows are
  # tokens (cRRGGBB a colour, else a hex code point), from dev/banner.py.
  function Write-Row([string]$row, [string]$tail = '') {
    $e = [char]27
    $c = $env:WT_SESSION -or ($env:COLORTERM -in 'truecolor', '24bit')
    $s = ''
    foreach ($t in ($row -split ' ')) {
      if ($t -eq '') { continue }
      if ($t[0] -eq 'c' -and $t.Length -eq 7) {
        if ($c) {
          $v = [Convert]::ToInt32($t.Substring(1), 16)
          $s += "${e}[38;2;$(($v -shr 16) -band 255);$(($v -shr 8) -band 255);$($v -band 255)m"
        }
      } else { $s += [string][char][Convert]::ToInt32($t, 16) }
    }
    if ($c) { $s += "${e}[0m" }
    [Console]::Error.WriteLine("  $s$tail")
  }
  function Write-NqBanner([string]$ver) {
    $enc = [Console]::OutputEncoding
    try {
      [Console]::OutputEncoding = [Text.Encoding]::UTF8
      [Console]::Error.WriteLine('')
      foreach ($r in @(
    '20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 c6c90ef 2880 c708cef 28c0 c7488ef 2840',
    '20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 c6498ee 28e0 c6894ee 281e c6c90ef 28c9 c708cef 28c0 c7488ef 28c8 c7884f0 28f3 c7c80f0 28c4 20 c8577f1 2880 c8973f1 2874 c8d6ff2 281a c916cf1 2809 c9469f0 2809 c9866ee 2819 c9b63ed 2832 c9e60eb 28c4 20 20 20 20 20 20 cb64be1 2880 cba48e0 28c0 cbd45de 28e4 cc042dd 2824 cc43fdb 2824 cc73cda 28c0',
    '20 20 20 20 20 20 20 c36c6ea 2880 c3ac2ea 28e0 c3ebeea 2834 c42baeb 2812 c47b5eb 2812 c4bb1ec 2812 c4fadec 2812 c53a9ec 2822 c57a5ed 2884 c5ba1ed 28e4 c5f9dee 2876 c6498ee 280b c6894ee 2809 20 20 20 20 c7c80f0 2808 c817bf1 28ff cffffff 289b 28e4 2836 2836 28a6 28c4 c9b63ed 2824 c9e60eb 282c ca25dea 2833 ca55ae8 2852 ca957e7 2812 cac54e5 28f2 caf51e4 2816 cb34ee3 289b cb64be1 287f cba48e0 282b cbd45de 2824 cc042dd 288d cc43fdb 28d1 cc73cda 287a ccb39d8 2895 cce36d7 28c4',
    'c19e3e7 28c0 c1ddfe7 2864 c21dbe8 28b6 c25d7e8 28cb c2ad2e9 286d c2ecee9 281d c32cae9 280b c36c6ea 2809 c3ac2ea 2832 c3ebeea 28a4 c42baeb 2840 c47b5eb 2880 c4bb1ec 28e0 c4fadec 2834 c53a9ec 280a c57a5ed 28a1 c5ba1ed 280f c5f9dee 2832 c6498ee 28c4 20 20 20 20 c7884f0 2880 c7c80f0 281e c817bf1 2801 cffffff 287f 2801 20 20 20 2839 2847 20 ca25dea 2880 ca55ae8 287c ca957e7 28af 20 caf51e4 28a0 cb34ee3 280e 20 20 20 20 20 cc73cda 2809 ccb39d8 2819 cce36d7 281b cd134d5 2837 cd531d4 28a4 cd82ed2 28c0 cdc2bd1 28e4 cdf28cf 28d6 ce225ce 28d2 ce622cc 2836 ce91fcb 28e6 ced1cc9 28e4 cf019c8 28c0',
    'c19e3e7 2809 c1ddfe7 281b c21dbe8 283b c25d7e8 282d c2ad2e9 283f c2ecee9 2836 c32cae9 28e4 c36c6ea 28a4 c3ac2ea 28e4 c3ebeea 28d6 c42baeb 281b c47b5eb 28af c4bb1ec 2840 20 c53a9ec 2870 c57a5ed 2803 20 20 c6498ee 2808 c6894ee 2833 c6c90ef 2884 c708cef 28c0 c7488ef 28f0 c7884f0 282f c7c80f0 2812 c817bf1 2803 cffffff 28f7 2840 20 20 20 28f0 2847 c9e60eb 28f4 ca25dea 284b 20 20 cac54e5 28f3 caf51e4 28c7 20 20 20 20 20 20 20 ccb39d8 2880 cce36d7 28e0 cd134d5 2874 cd531d4 281a cd82ed2 2819 cdc2bd1 282f cdf28cf 28bf ce225ce 28db ce622cc 287b ce91fcb 283f ced1cc9 281b cf019c8 2809',
    '20 20 20 20 20 20 c32cae9 2808 c36c6ea 2811 c3ac2ea 2826 c3ebeea 28c8 c42baeb 28c9 c47b5eb 28d9 c4bb1ec 287f c4fadec 283a c53a9ec 28d6 c57a5ed 2812 c5ba1ed 2812 c5f9dee 2812 c6498ee 2812 c6894ee 280a c6c90ef 28e9 c708cef 281f c7488ef 28a6 c7884f0 2840 20 20 cffffff 2808 281b 2836 2836 289e 282b c9b63ed 280a 20 ca25dea 2808 ca55ae8 2811 ca957e7 2876 cac54e5 2825 caf51e4 28c8 cb34ee3 28f3 cb64be1 28c4 cba48e0 28c0 cbd45de 2860 cc042dd 2824 cc43fdb 2896 cc73cda 28eb ccb39d8 2815 cce36d7 280b',
    '20 20 20 20 20 20 20 20 20 20 20 20 20 20 c53a9ec 2808 c57a5ed 2819 c5ba1ed 2812 c5f9dee 2816 c6498ee 2812 c6894ee 280b 20 20 20 c7884f0 2808 c7c80f0 2813 c817bf1 2822 c8577f1 2824 c8973f1 2824 c8d6ff2 2816 c916cf1 281b c9469f0 28a7 c9866ee 2840 20 20 ca25dea 28e0 ca55ae8 281e 20 20 20 20 20 cba48e0 2809 cbd45de 2809 cc042dd 2809 cc43fdb 2809',
    '20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 c9866ee 2809 c9b63ed 2813 c9e60eb 2809 ca25dea 2801')) {
        Write-Row $r
        Start-Sleep -Milliseconds 40
      }
      [Console]::Error.WriteLine('')
      Write-Row ('c19e3e7 4e c48b4eb 4f c7785f0 51 ca25cea 54 cc93bd9 49 cf019c8 53' -replace ' (c[0-9a-f]{6})', ' 20 $1') "  $ver"
      [Console]::Error.WriteLine("  post-quantum seals for the files your results came from")
    } finally { [Console]::OutputEncoding = $enc }
  }
  function Write-NqNext {
    [Console]::Error.WriteLine('')
    foreach ($n in @(
    @('make a key:', 'noqtis keygen -a ML-DSA-65 -o me'),
    @('seal a folder:', 'noqtis seal -k me results/'),
    @('check it:', 'noqtis check -p me.pub results/'),
    @('every command:', 'noqtis help'))) {
      [Console]::Error.WriteLine(('  {0,-16}{1}' -f $n[0], $n[1]))
    }
  }
  function Fail([string]$m) {
    if ($script:nqCopied) { $tail = 'the install into the prefix may be incomplete' }
    else { $tail = 'nothing was installed' }
    throw "noqtis install: error: $m; $tail"
  }
  function Get-File([string]$url, [string]$dest, [switch]$Bar) {
    try {
      $old = $ProgressPreference
      # PowerShell's own progress bar, for the archive in a console only
      if (-not ($Bar -and $script:nqTty)) { $ProgressPreference = 'SilentlyContinue' }
      # no redirects for plain http (localhost tests); GitHub's https
      # downloads redirect to their CDN
      if ($url -like 'http://*') {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dest -MaximumRedirection 0
      } else {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dest
      }
    } catch {
      return $false
    } finally {
      $ProgressPreference = $old
    }
    return $true
  }

  # Windows PowerShell 5.1 may default to TLS 1.0
  try {
    [Net.ServicePointManager]::SecurityProtocol =
      [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  } catch { }

  $prefix = $env:NOQTIS_PREFIX
  if (-not $prefix) { $prefix = Join-Path $HOME '.local' }
  $ver = $env:NOQTIS_VERSION
  if ($ver) { $ver = $ver.TrimStart('v') }
  if ($ver -and $ver -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$') {
    Fail "not a release version: $ver"
  }
  $sigmode = $env:NOQTIS_COSIGN
  if (-not $sigmode) { $sigmode = 'auto' }
  if ($sigmode -notin @('auto', '0', '1')) { Fail 'NOQTIS_COSIGN must be auto, 0 or 1' }
  $verify = $env:NOQTIS_VERIFY
  if (-not $verify) { $verify = '1' }
  if ($verify -notin @('0', '1')) { Fail 'NOQTIS_VERIFY must be 0 or 1' }
  # the release signing key (SECURITY.md)
  $signer = 'noqtis ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITExiNM+YezpSqyif5ZOhFb+abk4iy7CadyZnUMLRMj'
  # the post-quantum release keys (packaging/release-keys.asc, written here
  # by dev/relkeys.sh; empty until the keys exist)
  # BEGIN RELEASE KEYS
  $relkeys = '-----BEGIN PGP PUBLIC KEY BLOCK-----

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
KDM8
-----END PGP PUBLIC KEY BLOCK-----
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
PRsbz50=
-----END PGP PUBLIC KEY BLOCK-----
'
  # END RELEASE KEYS
  if ($env:NOQTIS_RELKEYS) { $relkeys = [IO.File]::ReadAllText($env:NOQTIS_RELKEYS) }
  $sshkey = $env:NOQTIS_SSHKEY
  if (-not $sshkey) { $sshkey = $signer }
  if ($sshkey -ne $signer) { Say 'the release key is NOQTIS_SSHKEY, not the one in SECURITY.md' }
  $base = $env:NOQTIS_BASE
  if (-not $base) { $base = "https://github.com/$repo/releases" }
  $base = $base.TrimEnd('/')
  if ($base -notmatch '^https://' -and
      $base -notmatch '^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?(/[^@]*)?$') {
    Fail "NOQTIS_BASE must be an https URL (or http to localhost): $base"
  }

  # 1. the archive for this machine
  $arch = $null
  try {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  } catch { }
  if (-not $arch) {
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
  }
  switch -Regex ($arch) {
    '^(X64|AMD64)$' { $target = 'windows-x86_64'; break }
    '^(Arm64|ARM64)$' { $target = 'windows-arm64'; break }
    default { Fail "no release archive for the $arch CPU; build from source" }
  }

  if ($ver) { $url = "$base/download/v$ver" } else { $url = "$base/latest/download" }

  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("noqtis-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    # 2. the sums, and their signature
    $sums = Join-Path $tmp 'SHA256SUMS'
    Step 'Fetch SHA256SUMS' "fetching $url/SHA256SUMS"
    if (-not (Get-File "$url/SHA256SUMS" $sums)) { Fail 'cannot download SHA256SUMS' }
    $table = @{}
    foreach ($line in Get-Content -LiteralPath $sums) {
      if ($line -match '^([0-9A-Fa-f]{64}) [ *]?(\S+)$') {
        if ($table.ContainsKey($Matches[2])) { Fail "SHA256SUMS lists $($Matches[2]) twice" }
        $table[$Matches[2]] = $Matches[1].ToLowerInvariant()
      }
    }
    $pat = '^noqtis-[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?-' + [regex]::Escape($target) + '\.zip$'
    if ($ver) {
      $name = "noqtis-$ver-$target.zip"
      if (-not $table.ContainsKey($name)) { Fail "SHA256SUMS of v$ver lists no $name" }
    } else {
      $names = @($table.Keys | Where-Object { $_ -match $pat })
      if ($names.Count -eq 0) { Fail "the latest release lists no archive for $target" }
      if ($names.Count -gt 1) { Fail "SHA256SUMS lists more than one archive for $target" }
      $name = $names[0]
      $ver = $name.Substring(7, $name.Length - 7 - $target.Length - 5)
    }
    $want = $table[$name]

    Step 'Check who signed it'
    $cosign = Get-Command cosign -ErrorAction SilentlyContinue
    if ($sigmode -eq '0') {
      Say 'NOQTIS_COSIGN=0: the Sigstore signature of SHA256SUMS is NOT checked'
    } elseif ($cosign) {
      Say 'checking the Sigstore signature of SHA256SUMS with cosign'
      $bundle = Join-Path $tmp 'SHA256SUMS.sigstore.json'
      if (-not (Get-File "$url/SHA256SUMS.sigstore.json" $bundle)) {
        Fail 'cosign is installed but SHA256SUMS.sigstore.json cannot be downloaded'
      }
      $id = "https://github.com/$repo/.github/workflows/release.yml@refs/tags/v$ver"
      & $cosign.Source verify-blob --bundle $bundle --certificate-identity $id `
        --certificate-oidc-issuer $issuer $sums
      if ($LASTEXITCODE -ne 0) { Fail 'the Sigstore signature of SHA256SUMS does not verify' }
      Say "Sigstore signature: good (release workflow of $repo, tag v$ver)"
      $cosok = $true
    } elseif ($sigmode -eq '1') {
      Fail 'NOQTIS_COSIGN=1 but cosign is not installed'
    } else {
      Say 'cosign not found: the Sigstore signature of SHA256SUMS is NOT checked'
    }
    # the post-quantum signatures, where a noqtis with gpgv is installed
    $pqok = $false
    $nqx = Get-Command noqtis -ErrorAction SilentlyContinue
    if ($verify -ne '0' -and $relkeys -and $nqx) {
      & $nqx.Source gpgv --help *> $null
      if ($LASTEXITCODE -eq 0) {
        $asc = Join-Path $tmp 'SHA256SUMS.asc'
        if (-not (Get-File "$url/SHA256SUMS.asc" $asc)) { Fail 'this release has no post-quantum signature (SHA256SUMS.asc)' }
        $rk = Join-Path $tmp 'relkeys.asc'
        [IO.File]::WriteAllText($rk, "$relkeys`n")
        & $nqx.Source gpgv --signatures 2 --keyring $rk $asc $sums *> (Join-Path $tmp 'pq.log')
        if ($LASTEXITCODE -ne 0) {
          Get-Content (Join-Path $tmp 'pq.log') | ForEach-Object { Say $_ }
          Fail 'the post-quantum signatures of SHA256SUMS do not verify'
        }
        Say 'post-quantum signatures: good (both release keys, checked with noqtis)'
        $pqok = $true
      }
    }
    if (-not $pqok -and $relkeys -and $verify -ne '0') {
      Say 'no noqtis here: the post-quantum signatures are not checked on this first install; the classical ones are'
    }
    # the SSH signature: who published the sums (Windows 10 and later
    # carry OpenSSH's ssh-keygen)
    $sshkg = Get-Command ssh-keygen -ErrorAction SilentlyContinue
    if ($verify -eq '0') {
      Say 'NOQTIS_VERIFY=0: who signed this release is NOT checked'
    } elseif ($sshkg) {
      $sig = Join-Path $tmp 'SHA256SUMS.sig'
      if (-not (Get-File "$url/SHA256SUMS.sig" $sig)) { Fail 'SHA256SUMS.sig cannot be downloaded' }
      $allowed = Join-Path $tmp 'signers'
      [IO.File]::WriteAllText($allowed, "$sshkey`n")
      # the sums as stdin, byte for byte (a PowerShell pipe would re-encode)
      $pr = Start-Process -FilePath $sshkg.Source -NoNewWindow -Wait -PassThru `
        -ArgumentList @('-Y', 'verify', '-f', "`"$allowed`"", '-I', 'noqtis', '-n', 'file', '-s', "`"$sig`"") `
        -RedirectStandardInput $sums -RedirectStandardOutput (Join-Path $tmp 'ssh.out') `
        -RedirectStandardError (Join-Path $tmp 'ssh.err')
      if ($pr.ExitCode -ne 0) {
        Get-Content (Join-Path $tmp 'ssh.err') | ForEach-Object { Say $_ }
        Fail 'the SSH signature of SHA256SUMS does not verify'
      }
      Say 'SSH signature: good (the noqtis release key)'
    } elseif ($pqok) {
      Say 'ssh-keygen not found: the SSH signature is not checked (the post-quantum ones were)'
    } elseif ($cosok) {
      Say 'ssh-keygen not found: the SSH signature is not checked (Sigstore was)'
    } else {
      Fail 'ssh-keygen (OpenSSH) is not installed, so who signed this release cannot be checked; install it (or cosign), or set NOQTIS_VERIFY=0 to go on without'
    }

    # 3. the archive, checked before anything else touches it
    $zip = Join-Path $tmp $name
    Step "Fetch $name" "fetching $url/$name"
    if (-not (Get-File "$url/$name" $zip -Bar)) { Fail "cannot download $name" }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($got -ne $want) {
      Say "SHA256SUMS says $want"
      Say "the download is $got"
      Fail "SHA-256 mismatch for $name"
    }
    Say "SHA-256 of $name matches SHA256SUMS"

    Step 'Check and unpack'
    # 4. every entry inside noqtis-<version>-<target>/, no absolute or ..
    $top = "noqtis-$ver-$target"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
      foreach ($e in $z.Entries) {
        $p = $e.FullName.Replace('\', '/')
        if (-not ($p -eq "$top/" -or $p.StartsWith("$top/"))) {
          Fail "$name has entries outside $top/"
        }
        if ($p -match '(^|/)\.\.(/|$)' -or $p -match '^[A-Za-z]:') {
          Fail "$name has an unsafe path: $p"
        }
      }
    } finally {
      $z.Dispose()
    }
    $x = Join-Path $tmp 'x'
    Expand-Archive -LiteralPath $zip -DestinationPath $x
    $src = Join-Path $x $top
    if (-not (Test-Path -LiteralPath (Join-Path $src 'bin\noqtis.exe'))) {
      Fail "$name has no bin\noqtis.exe"
    }

    Step "Install into $prefix"
    # 5. into the prefix: the library, header and pages first, the command last
    try {
      New-Item -ItemType Directory -Force -Path $prefix | Out-Null
      $probe = Join-Path $prefix ('.noqtis-' + [guid]::NewGuid().ToString('N'))
      [IO.File]::WriteAllText($probe, '')
      Remove-Item -LiteralPath $probe
    } catch {
      Fail "cannot write to $prefix; choose another with NOQTIS_PREFIX"
    }
    $script:nqCopied = $true
    foreach ($d in @('include', 'lib', 'share', 'bin')) {
      $from = Join-Path $src $d
      if (Test-Path -LiteralPath $from) {
        # file by file, so that a folder already in the prefix is merged
        # into, never nested inside
        $root = (Get-Item -LiteralPath $from).FullName.TrimEnd('\', '/')
        foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File) {
          $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
          $dest = Join-Path (Join-Path $prefix $d) $rel
          New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
          Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
        }
      }
    }
    if ($script:nqTty) {
      [Console]::Error.WriteLine('')
      # the first column as wide as the longest file name, so the columns hold
      $fmt = ' {0,-' + [Math]::Max(10, $name.Length) + '}  {1,-10} {2}'
      [Console]::Error.WriteLine(($fmt -f 'File', 'Size', 'Check'))
      [Console]::Error.WriteLine(($fmt -f 'SHA256SUMS',
          (Get-Size (Join-Path $tmp 'SHA256SUMS')), 'signature: see step 2'))
      [Console]::Error.WriteLine(($fmt -f $name, (Get-Size $zip), 'SHA-256 matches'))
      Write-NqBanner $ver
      [Console]::Error.WriteLine('')
      Mark " noqtis $ver" 'Green' "($target) installed into $prefix"
    } else {
      Say "installed noqtis $ver ($target) into $prefix"
    }
    $exe = Join-Path $prefix 'bin\noqtis.exe'
    if ($target -eq 'windows-arm64' -and $arch -notmatch '^(Arm64|ARM64)$') {
      Say 'ARM64 build on a non-ARM64 machine: not run'
    } else {
      & $exe version
      if ($LASTEXITCODE -ne 0) { Fail 'the installed noqtis does not run' }
    }
    $bin = Join-Path $prefix 'bin'
    $path = @($env:PATH -split ';' | ForEach-Object { $_.TrimEnd('\') })
    if ($path -notcontains $bin.TrimEnd('\')) {
      Say "add $bin to PATH, for example (for your user, new windows):"
      Say "  [Environment]::SetEnvironmentVariable('PATH', `"$bin;`" + [Environment]::GetEnvironmentVariable('PATH', 'User'), 'User')"
    }
    if ($script:nqTty) { Write-NqNext }
  } finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}

Install-Noqtis
