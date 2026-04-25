#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ConfigFile = "config.psd1"
)

Add-Type -AssemblyName System.Numerics
$ErrorActionPreference = "Stop"

# ==================== 1. Configuration Loading & Initialization ====================

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $colorMap = @{ "INFO" = "White"; "WARN" = "Yellow"; "ERROR" = "Red"; "SUCCESS" = "Green" }
    $color = $colorMap[$Level]
    if (-not $color) { $color = "White" }
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $color
}

function Get-ScriptConfig {
    # Default built-in configuration
    $DefaultConfig = @{
        Urls = @{
            ProxyList  = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt"
            DirectList = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt"
        }
        Files = @{
            BypassAcl  = "bypass_domain.acl"
            ProxyAcl   = "proxy_domain.acl"
            OutputFile = "my-bypass-lan-china.acl"
        }
        Settings = @{
            IncludeIPv6 = $true
        }
    }

    # Prioritize loading PSD1 configuration file
    $configPath = Join-Path $PSScriptRoot $ConfigFile
    if (Test-Path $configPath) {
        try {
            Write-Log "Loading configuration from ${configPath}..." "SUCCESS"
            return Import-PowerShellDataFile -Path $configPath
        } catch {
            Write-Log "Failed to load configuration file, falling back to defaults: $_" "WARN"
        }
    }
    return $DefaultConfig
}

# ==================== 2. Core Conversion & Utility Functions ====================

function Is-DomainCoveredByWildcard {
    <#
    .SYNOPSIS
        Checks if a bare domain (no prefix) is covered by any parent domain in the given set.
        E.g. "a.b.example.com" is covered if "b.example.com" or "example.com" is in $parentSet.
    #>
    param(
        [string]$Domain,
        [System.Collections.Generic.HashSet[string]]$ParentSet
    )
    # Walk up the domain hierarchy: a.b.example.com → b.example.com → example.com → com
    $parts = $Domain.Split('.')
    for ($i = 1; $i -lt $parts.Length; $i++) {
        $parentDomain = ($parts[$i..($parts.Length - 1)] -join '.')
        if ($ParentSet.Contains($parentDomain)) {
            return $true
        }
    }
    return $false
}

function Remove-RedundantDomains {
    <#
    .SYNOPSIS
        Removes redundant domain entries covered by broader ||domain rules.
        Uses O(n*L) algorithm: for each domain, walks up the hierarchy (max L ~10 levels)
        and checks O(1) HashSet membership. Much faster than O(n^2) wildcard matching.
    #>
    param(
        [System.Collections.Generic.HashSet[string]]$DomainSet
    )
    if (-not $DomainSet -or $DomainSet.Count -eq 0) { return $DomainSet }

    $subdomainWild = New-Object System.Collections.Generic.List[string]   # || entries
    $exactWild    = New-Object System.Collections.Generic.List[string]   # | entries
    $regexList    = New-Object System.Collections.Generic.List[string]   # ^...$ entries

    foreach ($entry in $DomainSet) {
        if ($entry.StartsWith('||')) {
            $subdomainWild.Add($entry)
        } elseif ($entry.StartsWith('|')) {
            $exactWild.Add($entry)
        } elseif ($entry.StartsWith('^') -and $entry.EndsWith('$')) {
            $regexList.Add($entry)
        } else {
            $regexList.Add($entry)
        }
    }

    Write-Log "Processing $($subdomainWild.Count) wildcard (||) entries..."
    # Sort || entries by length ascending (shorter = more generic, should be kept first)
    $sortedSubdomain = $subdomainWild | Sort-Object { $_.Length }
    $keptDomainSet = New-Object System.Collections.Generic.HashSet[string]  # bare domains kept so far
    $keptSubdomain = New-Object System.Collections.Generic.List[string]

    $count = 0; $total = $sortedSubdomain.Count; $logInterval = [Math]::Max(10000, [Math]::Floor($total / 20))
    foreach ($entry in $sortedSubdomain) {
        $domainPart = $entry.Substring(2)  # strip "||"
        # O(L) check: walk up domain hierarchy, each parent check is O(1) HashSet lookup
        $covered = Is-DomainCoveredByWildcard -Domain $domainPart -ParentSet $keptDomainSet
        if (-not $covered) {
            $keptDomainSet.Add($domainPart) | Out-Null
            $keptSubdomain.Add($entry)
        }
        $count++
        if ($count % $logInterval -eq 0 -or $count -eq $total) {
            Write-Log "$count/$total wildcard entries processed, kept $($keptSubdomain.Count) so far..."
        }
    }
    Write-Log "Wildcard dedup done: $($subdomainWild.Count) -> $($keptSubdomain.Count)" "SUCCESS"

    Write-Log "Processing $($exactWild.Count) exact (|) entries against kept wildcards..."
    $keptExact = New-Object System.Collections.Generic.List[string]
    $count = 0; $total = $exactWild.Count; $logInterval = [Math]::Max(10000, [Math]::Floor($total / 20))
    foreach ($entry in $exactWild) {
        $domainPart = $entry.Substring(1)  # strip "|"
        # Check if this exact domain is covered by any kept wildcard
        $covered = $false
        if ($keptDomainSet.Contains($domainPart)) {
            $covered = $true
        } elseif (-not $covered) {
            $covered = Is-DomainCoveredByWildcard -Domain $domainPart -ParentSet $keptDomainSet
        }
        if (-not $covered) {
            $keptExact.Add($entry)
        }
        $count++
        if ($count % $logInterval -eq 0 -or $count -eq $total) {
            Write-Log "$count/$total exact entries processed, kept $($keptExact.Count) so far..."
        }
    }
    Write-Log "Exact dedup done: $($exactWild.Count) -> $($keptExact.Count)" "SUCCESS"

    # Rebuild result set
    $result = New-Object System.Collections.Generic.HashSet[string]
    foreach ($entry in $keptSubdomain) { [void]$result.Add($entry) }
    foreach ($entry in $keptExact) { [void]$result.Add($entry) }
    foreach ($entry in $regexList) { [void]$result.Add($entry) }

    return $result
}

function Convert-DomainToACL {
    <#
    .SYNOPSIS
        Converts domain rules to ACL format using Loyalsoldier rule parsing logic.
    #>
    param([string]$Line)
    $raw = $Line.Trim()

    # Ignore empty lines and comments (# or !)
    if ([string]::IsNullOrWhiteSpace($raw) -or $raw -match "^[#!]") { return $null }

    # Already in ACL format: | or || prefix - return as-is
    if ($raw.StartsWith('|')) {
        return $raw
    }

    # 2.3 regexp: lines - use the regex part directly
    if ($raw -like "regexp:*") {
        return $raw.Substring(7)
    }

    # 2.2 full: lines - convert to exact domain match (|)
    if ($raw -like "full:*") {
        return "|" + $raw.Substring(5)
    }

    # Compatibility for domain: prefix (if any)
    if ($raw -like "domain:*") {
        return "||" + $raw.Substring(7)
    }

    # 2.1 Single domain - convert to subdomain match (||)
    # Basic validation: must contain at least one dot
    if ($raw -match "\.") {
        return "||$raw"
    }

    return $null
}

function Convert-Int64ToIPv4 {
    param([int64]$Num)
    return @(
        ($Num -shr 24) -band 0xFF
        ($Num -shr 16) -band 0xFF
        ($Num -shr 8) -band 0xFF
        $Num -band 0xFF
    ) -join "."
}

function Convert-IPv4RangeToCIDR {
    param([string]$StartIP, [int64]$Count)
    $start = Convert-IPv4ToInt64 $StartIP
    $end = $start + $Count
    $res = New-Object System.Collections.Generic.List[string]

    while ($start -lt $end) {
        $max_mask = 32
        if ($start -ne 0) {
            $lsb = $start -band -$start
            $p = 0; $temp = $lsb
            while ($temp -gt 0 -and ($temp -band 1) -eq 0) { $temp = $temp -shr 1; $p++ }
            $max_mask = 32 - $p
        } else {
            $max_mask = 0
        }

        $diff = $end - $start
        $mask = 32
        $size = [int64]1
        while ($mask -gt $max_mask -and ($size -shl 1) -le $diff) {
            $size = $size -shl 1
            $mask--
        }

        $res.Add("$(Convert-Int64ToIPv4 $start)/$mask")
        $start += $size
    }
    return $res
}

function Convert-IPv4ToInt64 {
    param([string]$IPv4)
    $parts = $IPv4 -split "\."
    return ([int64]$parts[0] -shl 24) + ([int64]$parts[1] -shl 16) + ([int64]$parts[2] -shl 8) + [int64]$parts[3]
}

function Convert-IPv6ToBigInt {
    param([string]$IPv6)
    $ip = [System.Net.IPAddress]::Parse($IPv6)
    $bytes = $ip.GetAddressBytes()
    [Array]::Reverse($bytes)
    $bytesWithZero = New-Object byte[] ($bytes.Length + 1)
    [Array]::Copy($bytes, $bytesWithZero, $bytes.Length)
    return [System.Numerics.BigInteger]::new($bytesWithZero)
}

function Merge-CIDRList {
    <#
    .SYNOPSIS
        Sorts and merges adjacent or overlapping CIDR ranges.
    #>
    param(
        [string[]]$CIDRList,
        [ValidateSet("ipv4", "ipv6")]
        [string]$Type
    )

    if (-not $CIDRList -or $CIDRList.Count -eq 0) { return @() }

    $bits = if ($Type -eq "ipv4") { 32 } else { 128 }
    $objects = New-Object System.Collections.Generic.List[PSCustomObject]

    foreach ($cidr in $CIDRList) {
        $parts = $cidr -split "/"
        if ($parts.Count -lt 2) { continue }
        $num = if ($Type -eq "ipv4") { Convert-IPv4ToInt64 $parts[0] } else { Convert-IPv6ToBigInt $parts[0] }
        $objects.Add([PSCustomObject]@{ Num = $num; Prefix = [int]$parts[1]; CIDR = $cidr })
    }

    $sorted = $objects | Sort-Object Num, Prefix

    if ($sorted.Count -eq 0) { return @() }

    $merged = New-Object System.Collections.Generic.List[PSCustomObject]
    $current = $sorted[0]

    for ($i = 1; $i -lt $sorted.Count; $i++) {
        $next = $sorted[$i]
        $currentRangeSize = [System.Numerics.BigInteger]::Pow(2, $bits - $current.Prefix)
        $currentEnd = $current.Num + $currentRangeSize - 1

        if ($next.Num -le $currentEnd) {
            # Included, skip smaller range
            continue
        }
        elseif ($next.Num -eq ($currentEnd + 1) -and $current.Prefix -eq $next.Prefix) {
            # Adjacent merge logic
            $newPrefix = $current.Prefix - 1
            $newRangeSize = [System.Numerics.BigInteger]::Pow(2, $bits - $newPrefix)
            if ($newPrefix -ge 0 -and ($current.Num % $newRangeSize) -eq 0) {
                $current.Prefix = $newPrefix
                $i--; continue
            }
        }

        $merged.Add($current)
        $current = $next
    }
    $merged.Add($current)

    $result = New-Object System.Collections.Generic.List[string]
    foreach ($item in $merged) {
        if ($Type -eq "ipv4") {
            $result.Add("$(Convert-Int64ToIPv4 $item.Num)/$($item.Prefix)")
        } else {
            $result.Add("$(Convert-BigIntToIPv6 $item.Num)/$($item.Prefix)")
        }
    }
    return $result
}

function Convert-BigIntToIPv6 {
    param([System.Numerics.BigInteger]$Num)
    $bytes = $Num.ToByteArray()
    if ($bytes.Length -gt 16) { $bytes = $bytes[0..15] }
    elseif ($bytes.Length -lt 16) {
        $newBytes = New-Object byte[] 16
        [Array]::Copy($bytes, $newBytes, $bytes.Length)
        $bytes = $newBytes
    }
    [Array]::Reverse($bytes)
    return ([System.Net.IPAddress]::new($bytes)).IPAddressToString
}

# ==================== 3. Data Fetching & Parsing ====================

function Get-ChinaIPFromAPNIC {
    param([string]$IPType = "both")
    $url = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
    Write-Log "Downloading IP data from APNIC..."
    try {
        $resp = Invoke-RestMethod -Uri $url -TimeoutSec 60 -UseBasicParsing
        $lines = $resp -split "`r?`n"
        $res = @{ IPv4 = [System.Collections.Generic.List[string]]::new(); IPv6 = [System.Collections.Generic.List[string]]::new() }
        foreach ($line in ($lines | Where-Object { $_ -match "^apnic\|CN\|(ipv4|ipv6)\|.*\|(allocated|assigned)$" })) {
            $p = $line -split "\|"
            if ($p[2] -eq "ipv4" -and ($IPType -match "ipv4|both")) {
                $cidrs = Convert-IPv4RangeToCIDR $p[3] ([int64]$p[4])
                foreach ($c in $cidrs) { $res.IPv4.Add($c) }
            } elseif ($p[2] -eq "ipv6" -and ($IPType -match "ipv6|both")) {
                $res.IPv6.Add("$($p[3])/$($p[4])")
            }
        }
        return $res
    } catch { throw "Failed to download APNIC data: $_" }
}

function Get-RemoteDomainList {
    <#
    .SYNOPSIS
        Fetches and parses a remote domain list into ACL format.
    #>
    param([string]$Url, [string]$Name)
    Write-Log "Downloading remote list [$Name]..."
    try {
        $resp = Invoke-RestMethod -Uri $Url -TimeoutSec 60 -UseBasicParsing
        $lines = $resp -split "`r?`n"
        $results = New-Object System.Collections.Generic.List[string]
        foreach ($line in $lines) {
            $acl = Convert-DomainToACL $line
            if ($acl) { $results.Add($acl) }
        }
        Write-Log "Parsing complete: Found $($results.Count) rules" "SUCCESS"
        return $results
    } catch {
        Write-Log "Failed to fetch from ${Url}: $_" "WARN"
        return @()
    }
}

function Read-LocalDomainFile {
    param([string]$FilePath)
    $results = New-Object System.Collections.Generic.List[string]
    if (Test-Path $FilePath) {
        $content = Get-Content $FilePath -Encoding UTF8
        foreach ($line in $content) {
            $acl = Convert-DomainToACL $line
            if ($acl) { $results.Add($acl) }
        }
    }
    return $results
}

# ==================== 4. Main Script Logic ====================

try {
    Write-Log "========== GetChinaIP ACL Generator =========="
    $Config = Get-ScriptConfig
    $OutputFile = $Config.Files.OutputFile
    $IncludeIPv6 = $Config.Settings.IncludeIPv6

    # 4.1 Fetch and Optimize IP Ranges
    $ipTypeToFetch = if ($IncludeIPv6) { "both" } else { "ipv4" }
    $chinaData = Get-ChinaIPFromAPNIC -IPType $ipTypeToFetch

    # Merge IPv4
    $allIPv4 = [System.Collections.Generic.List[string]]::new()
    foreach ($ip in @("0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.168.0.0/16","224.0.0.0/4")) { $allIPv4.Add($ip) }
    foreach ($ip in $chinaData.IPv4) { $allIPv4.Add($ip) }
    $optimizedIPv4 = Merge-CIDRList -CIDRList ($allIPv4 | Select-Object -Unique) -Type "ipv4"

    # Merge IPv6
    $optimizedIPv6 = @()
    if ($IncludeIPv6) {
        $allIPv6 = [System.Collections.Generic.List[string]]::new()
        foreach ($ip in @("::1/128","::/128","fc00::/7","fe80::/10","ff00::/8")) { $allIPv6.Add($ip) }
        foreach ($ip in $chinaData.IPv6) { $allIPv6.Add($ip) }
        $optimizedIPv6 = Merge-CIDRList -CIDRList ($allIPv6 | Select-Object -Unique) -Type "ipv6"
    }

    # 4.2 Process Domain Collections
    $bypassDomainsSet = New-Object System.Collections.Generic.HashSet[string]
    $proxyDomainsSet  = New-Object System.Collections.Generic.HashSet[string]

    # A. Default Built-in Bypass List
    $defaultBypass = @("||cn","||baidu.com","||taobao.com","||jd.com","||qq.com","||alipay.com","||bilibili.com","||mi.com")
    foreach ($d in $defaultBypass) { [void]$bypassDomainsSet.Add($d) }

    # B. Fetch Remote Direct List
    $remoteDirect = Get-RemoteDomainList -Url $Config.Urls.DirectList -Name "Direct List"
    foreach ($d in $remoteDirect) { [void]$bypassDomainsSet.Add($d) }

    # C. Fetch Remote Proxy List
    $remoteProxy = Get-RemoteDomainList -Url $Config.Urls.ProxyList -Name "Proxy List"
    foreach ($d in $remoteProxy) { [void]$proxyDomainsSet.Add($d) }

    # D. Load Local Custom Files
    $localBypass = Read-LocalDomainFile -FilePath $Config.Files.BypassAcl
    foreach ($d in $localBypass) { [void]$bypassDomainsSet.Add($d) }

    $localProxy = Read-LocalDomainFile -FilePath $Config.Files.ProxyAcl
    foreach ($d in $localProxy) { [void]$proxyDomainsSet.Add($d) }

    # F. Deduplicate: Remove from proxy list any domains already covered by bypass list
    # Local bypass_domain.acl has higher priority than remote proxy list
    foreach ($d in $bypassDomainsSet) {
        [void]$proxyDomainsSet.Remove($d)
    }

    # G. Remove redundant domains within each list (e.g. ||steamcontent.com covers |*.steamcontent.com)
    Write-Log "Removing redundant domains from bypass list..."
    $bypassDomainsSet = Remove-RedundantDomains -DomainSet $bypassDomainsSet
    Write-Log "Removing redundant domains from proxy list..."
    $proxyDomainsSet = Remove-RedundantDomains -DomainSet $proxyDomainsSet

    # 4.3 Assemble ACL Content
    Write-Log "Assembling final content..."
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("[proxy_all]")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[bypass_list]")

    # Write IP Ranges
    foreach ($ip in $optimizedIPv4) { [void]$sb.AppendLine($ip) }
    foreach ($ip in $optimizedIPv6) { [void]$sb.AppendLine($ip) }

    # Write Bypass Domains (Sorted)
    foreach ($domain in ($bypassDomainsSet | Sort-Object)) { [void]$sb.AppendLine($domain) }

    # Write Proxy List
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("[proxy_list]")
    foreach ($domain in ($proxyDomainsSet | Sort-Object)) { [void]$sb.AppendLine($domain) }

    # 4.4 Save File
    $outputPath = [System.IO.Path]::GetFullPath($OutputFile)
    $utf8NoBOM = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($outputPath, $sb.ToString(), $utf8NoBOM)

    Write-Log "File successfully saved to: ${outputPath}" "SUCCESS"
    Write-Log "Statistics: Bypass IPs ($($optimizedIPv4.Count + $optimizedIPv6.Count)), Bypass Domains ($($bypassDomainsSet.Count)), Proxy Domains ($($proxyDomainsSet.Count))" "INFO"
    Write-Log "========== Execution Complete ==========" "SUCCESS"

} catch {
    Write-Log "Error: $_" "ERROR"
    Write-Log "Stack Trace: $($_.ScriptStackTrace)" "ERROR"
    exit 1
}
