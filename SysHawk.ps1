#Requires -Version 5.1

<#
.SYNOPSIS
    SysHawk - PowerShell System Hunter

.DESCRIPTION
    Comprehensive point-in-time system snapshot for Windows environments.
    Hunts down system information across multiple domains for rapid diagnostics.

.PARAMETER QuickScan
    Reduced scope for faster execution (skips detailed event log analysis)

.PARAMETER ExportJson
    Exports collected data to a timestamped JSON file

.PARAMETER ExportPath
    Directory for the JSON export (defaults to the current directory)

.EXAMPLE
    .\SysHawk.ps1

.EXAMPLE
    .\SysHawk.ps1 -QuickScan -ExportJson

.NOTES
    Author: Ulises Paiz
    Version: 1.5
    Linkedin: https://www.linkedin.com/in/ulises-paiz/
#>

[CmdletBinding()]
param(
    [switch]$QuickScan,
    [switch]$ExportJson,
    [ValidateNotNullOrEmpty()]
    [string]$ExportPath = (Get-Location).Path
)

# Script-scoped state
$script:SysHawkData = @{}
$script:StartTime = Get-Date
$script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

#region ASCII Art and Branding
function Show-SysHawkBanner {
    $banner = @'

  _____           _    _                _
 / ____|         | |  | |              | |
| (___  _   _ ___| |__| | __ ___      _| | __
 \___ \| | | / __|  __  |/ _` \ \ /\ / / |/ /
 ____) | |_| \__ \ |  | | (_| |\ V  V /|   <
|_____/ \__, |___/_|  |_|\__,_| \_/\_/ |_|\_\
         __/ |
        |___/
                    |
____________    __ -+-  ____________
\_____     /   /_ \ |   \     _____/        🎯 HUNTING SYSTEM QUARRY
 \_____    \____/  \____/    _____/         ═══════════════════════════
  \_____                    _____/          ► Swooping for Intel...
     \___________  ___________/
               /____\

    ┌─────────────────────────────────────────────────────────────┐
    │  🔍 QUARRY DETECTED:                                        │
    │  💾 Disk Usage        📊 Memory Stats      🔗 Network Info   │
    │  📝 Event Logs        🛡️  Security Status  ⚙️  Services     │
    │  👤 AD Users          🔄 System Health    📈 Performance    │
    └─────────────────────────────────────────────────────────────┘

                ░░░  S Y S T E M   R E C O N   ░░░
               ░░░░░  H A W K   E Y E   V I E W  ░░░░░

    ═══════════════════════════════════════════════════════════════
     🦅 PowerShell Predator  |  Hunting Down System Issues  🎯
    ═══════════════════════════════════════════════════════════════

'@
    Write-Host $banner -ForegroundColor Cyan
    Write-Host "    Scan initiated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Yellow
    Write-Host "    Target: $env:COMPUTERNAME" -ForegroundColor Green
    Write-Host "    Privileges: $(if ($script:IsElevated) { 'Administrator' } else { 'Standard user (some checks limited)' })" -ForegroundColor $(if ($script:IsElevated) { 'Green' } else { 'Yellow' })
    Write-Host ""
}
#endregion

#region Utility Functions
function Write-SectionHeader {
    param([string]$Title, [string]$Icon = "🔍")
    Write-Host ""
    Write-Host "    $Icon ══════ $Title ══════" -ForegroundColor Cyan
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "INFO")
    $statusColor = switch ($Status) {
        "OK" { "Green" }
        "WARNING" { "Yellow" }
        "ERROR" { "Red" }
        default { "White" }
    }
    $statusIcon = switch ($Status) {
        "OK" { "[+]" }
        "WARNING" { "[!]" }
        "ERROR" { "[X]" }
        default { "[-]" }
    }
    Write-Host "    ├─ $statusIcon $Label`: " -NoNewline -ForegroundColor Gray
    Write-Host $Value -ForegroundColor $statusColor
}

function Write-ProgressBar {
    param([int]$Percent, [int]$Width = 20, [string]$Color = "Green")
    $Percent = [math]::Max(0, [math]::Min(100, $Percent))
    $filled = [math]::Floor($Width * $Percent / 100)
    $empty = $Width - $filled
    $bar = ("#" * $filled) + ("." * $empty)
    Write-Host $bar -ForegroundColor $Color -NoNewline
    Write-Host " $Percent%" -ForegroundColor White
}

function Get-FormattedBytes {
    param([double]$Bytes)
    $sizes = 'B','KB','MB','GB','TB','PB'
    $i = 0
    while ($Bytes -ge 1KB -and $i -lt ($sizes.Length - 1)) {
        $Bytes /= 1KB
        $i++
    }
    return "{0:N2} {1}" -f $Bytes, $sizes[$i]
}
#endregion

#region Data Collection Functions
function Get-DiskIntelligence {
    Write-SectionHeader "Disk Intelligence" "💾"
    Write-Host "    └─ Scanning drives..." -ForegroundColor Gray
    $diskData = @()

    try {
        $disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType = 3"
        foreach ($disk in $disks) {
            if (-not $disk.Size) { continue }
            $freeSpace = [math]::Round(($disk.FreeSpace / 1GB), 2)
            $totalSpace = [math]::Round(($disk.Size / 1GB), 2)
            $usedSpace = [math]::Round($totalSpace - $freeSpace, 2)
            $percentFree = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1)
            $percentUsed = 100 - $percentFree

            $status = if ($percentFree -lt 10) { "ERROR" } elseif ($percentFree -lt 20) { "WARNING" } else { "OK" }

            Write-Host "    ├─ Drive $($disk.DeviceID) " -NoNewline -ForegroundColor Gray
            Write-ProgressBar $percentUsed 15 $(if ($status -eq "ERROR") { "Red" } elseif ($status -eq "WARNING") { "Yellow" } else { "Green" })
            Write-StatusLine "   └─ Space" "$usedSpace GB / $totalSpace GB used ($percentFree% free)" $status

            $diskData += @{
                Drive = $disk.DeviceID
                TotalGB = $totalSpace
                UsedGB = $usedSpace
                FreeGB = $freeSpace
                PercentFree = $percentFree
                Status = $status
            }
        }
    }
    catch {
        Write-StatusLine "Disk Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }

    $script:SysHawkData.Disks = $diskData
}

function Get-MemoryIntelligence {
    Write-SectionHeader "Memory Intelligence" "📊"
    Write-Host "    └─ Analyzing memory usage..." -ForegroundColor Gray

    try {
        $memory = Get-CimInstance -ClassName Win32_OperatingSystem
        $totalMem = [math]::Round($memory.TotalVisibleMemorySize / 1MB, 2)
        $freeMem = [math]::Round($memory.FreePhysicalMemory / 1MB, 2)
        $usedMem = [math]::Round($totalMem - $freeMem, 2)
        $percentUsed = [math]::Round(($usedMem / $totalMem) * 100, 1)

        $status = if ($percentUsed -gt 90) { "ERROR" } elseif ($percentUsed -gt 80) { "WARNING" } else { "OK" }

        Write-Host "    ├─ Physical Memory " -NoNewline -ForegroundColor Gray
        Write-ProgressBar $percentUsed 15 $(if ($status -eq "ERROR") { "Red" } elseif ($status -eq "WARNING") { "Yellow" } else { "Green" })
        Write-StatusLine "   └─ Usage" "$usedMem GB / $totalMem GB used ($percentUsed%)" $status
        Write-StatusLine "Available Memory" (Get-FormattedBytes ($memory.FreePhysicalMemory * 1KB)) "OK"

        # Top memory consumers
        $topProcesses = Get-Process | Sort-Object WorkingSet -Descending | Select-Object -First 5
        if ($topProcesses) {
            Write-StatusLine "Top Memory Consumer" "$($topProcesses[0].ProcessName) ($(Get-FormattedBytes $topProcesses[0].WorkingSet))" "INFO"
        }

        $script:SysHawkData.Memory = @{
            TotalGB = $totalMem
            UsedGB = $usedMem
            FreeGB = $freeMem
            PercentUsed = $percentUsed
            Status = $status
            TopProcesses = $topProcesses | ForEach-Object {
                @{ Name = $_.ProcessName; MemoryMB = [math]::Round($_.WorkingSet / 1MB, 2) }
            }
        }
    }
    catch {
        Write-StatusLine "Memory Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-NetworkIntelligence {
    Write-SectionHeader "Network Intelligence" "🔗"
    Write-Host "    └─ Scanning network adapters..." -ForegroundColor Gray

    try {
        $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
        $networkData = @()

        foreach ($adapter in $adapters) {
            $ipConfig = Get-NetIPConfiguration -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue
            if ($ipConfig -and $ipConfig.IPv4Address) {
                # Convert LinkSpeed to Mbps safely (handles values like "2.5 Gbps")
                $linkSpeedMbps = "Unknown"
                try {
                    if ($adapter.LinkSpeed -match '([\d.]+)\s*(Gbps|Mbps|Kbps)') {
                        $speed = [double]$matches[1]
                        $unit = $matches[2]
                        switch ($unit) {
                            "Gbps" { $linkSpeedMbps = "$($speed * 1000) Mbps" }
                            "Mbps" { $linkSpeedMbps = "$speed Mbps" }
                            "Kbps" { $linkSpeedMbps = "$($speed / 1000) Mbps" }
                        }
                    }
                    elseif ($adapter.LinkSpeed -is [int64] -or $adapter.LinkSpeed -is [uint64]) {
                        $linkSpeedMbps = "$([math]::Round($adapter.LinkSpeed / 1e6, 0)) Mbps"
                    }
                }
                catch {
                    $linkSpeedMbps = "$($adapter.LinkSpeed)"
                }

                # Display adapter info
                Write-StatusLine "$($adapter.Name)" "$($ipConfig.IPv4Address.IPAddress) ($linkSpeedMbps)" "OK"

                # Display detailed network config
                Write-StatusLine "  └─ Subnet Mask" "/$($ipConfig.IPv4Address.PrefixLength)" "INFO"

                if ($ipConfig.IPv4DefaultGateway) {
                    Write-StatusLine "  └─ Default Gateway" $ipConfig.IPv4DefaultGateway.NextHop "INFO"
                }

                if ($ipConfig.DNSServer) {
                    $dnsServers = $ipConfig.DNSServer.ServerAddresses -join ", "
                    Write-StatusLine "  └─ DNS Servers" $dnsServers "INFO"
                }

                # Get DHCP info if available
                $dhcpEnabled = "Unknown"
                try {
                    $dhcpEnabled = (Get-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop).Dhcp
                    Write-StatusLine "  └─ DHCP" $(if ($dhcpEnabled -eq "Enabled") { "Enabled" } else { "Static" }) "INFO"
                }
                catch {
                    Write-StatusLine "  └─ DHCP" "Unknown" "INFO"
                }

                $networkData += @{
                    Name = $adapter.Name
                    IPAddress = $ipConfig.IPv4Address.IPAddress
                    SubnetMask = $ipConfig.IPv4Address.PrefixLength
                    Gateway = if ($ipConfig.IPv4DefaultGateway) { $ipConfig.IPv4DefaultGateway.NextHop } else { "None" }
                    DNSServers = if ($ipConfig.DNSServer) { $ipConfig.DNSServer.ServerAddresses } else { @() }
                    LinkSpeed = $linkSpeedMbps
                    DHCPEnabled = "$dhcpEnabled"
                }
            }
        }

        # Connectivity tests (TCP-based so they work where ICMP ping is blocked)
        Write-Host "    └─ Testing connectivity..." -ForegroundColor Gray
        $dnsTest = Test-NetConnection -ComputerName "8.8.8.8" -Port 53 -InformationLevel Quiet -WarningAction SilentlyContinue
        $internetTest = Test-NetConnection -ComputerName "www.msftconnecttest.com" -Port 80 -InformationLevel Quiet -WarningAction SilentlyContinue

        Write-StatusLine "DNS Connectivity" $(if ($dnsTest) { "Online" } else { "Failed" }) $(if ($dnsTest) { "OK" } else { "ERROR" })
        Write-StatusLine "Internet Access" $(if ($internetTest) { "Online" } else { "Failed" }) $(if ($internetTest) { "OK" } else { "ERROR" })

        $script:SysHawkData.Network = @{
            Adapters = $networkData
            DNSConnectivity = [bool]$dnsTest
            InternetAccess = [bool]$internetTest
        }
    }
    catch {
        Write-StatusLine "Network Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-SecurityIntelligence {
    Write-SectionHeader "Security Intelligence" "🛡️"

    try {
        # Windows Defender status
        $rtProtection = $null
        $lastScan = $null
        $defenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($defenderStatus) {
            $rtProtection = $defenderStatus.RealTimeProtectionEnabled
            $lastScan = $defenderStatus.QuickScanStartTime

            Write-StatusLine "Real-time Protection" $(if ($rtProtection) { "Enabled" } else { "Disabled" }) $(if ($rtProtection) { "OK" } else { "ERROR" })
            Write-StatusLine "Last Quick Scan" $(if ($lastScan) { $lastScan.ToString() } else { "Never" }) "INFO"
        }
        else {
            Write-StatusLine "Windows Defender" "Status unavailable" "WARNING"
        }

        # Firewall status
        $firewallProfiles = Get-NetFirewallProfile
        foreach ($fwProfile in $firewallProfiles) {
            $status = if ($fwProfile.Enabled) { "OK" } else { "WARNING" }
            Write-StatusLine "Firewall ($($fwProfile.Name))" $(if ($fwProfile.Enabled) { "Enabled" } else { "Disabled" }) $status
        }

        # Recent audit failures (reading the Security log requires elevation)
        if (-not $QuickScan) {
            if ($script:IsElevated) {
                $auditFailureKeyword = 0x10000000000000  # AuditFailure
                $securityEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Keywords=$auditFailureKeyword; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 50 -ErrorAction SilentlyContinue
                $eventCount = @($securityEvents).Count
                $countDisplay = if ($eventCount -ge 50) { "50+" } else { "$eventCount" }
                Write-StatusLine "Audit Failures (24h)" "$countDisplay events" $(if ($eventCount -gt 5) { "WARNING" } else { "OK" })
            }
            else {
                Write-StatusLine "Audit Failures (24h)" "Skipped (requires elevation)" "INFO"
            }
        }

        $script:SysHawkData.Security = @{
            DefenderEnabled = $rtProtection
            LastScan = $lastScan
            FirewallProfiles = $firewallProfiles | ForEach-Object { @{ Name = "$($_.Name)"; Enabled = [bool]$_.Enabled } }
        }
    }
    catch {
        Write-StatusLine "Security Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-ADIntelligence {
    Write-SectionHeader "Active Directory Intelligence" "👤"

    try {
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
        $domain = $computerSystem.Domain
        $domainRole = switch ($computerSystem.DomainRole) {
            0 { "Standalone Workstation" }
            1 { "Member Workstation" }
            2 { "Standalone Server" }
            3 { "Member Server" }
            4 { "Backup Domain Controller" }
            5 { "Primary Domain Controller" }
            default { "Unknown" }
        }

        Write-StatusLine "Domain" $domain "OK"
        Write-StatusLine "Domain Role" $domainRole "INFO"

        # Current user info
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        Write-StatusLine "Current User" $currentUser.Name "INFO"

        $dcTest = $null
        if ($computerSystem.PartOfDomain) {
            # Domain connectivity test
            $dcTest = Test-ComputerSecureChannel -ErrorAction SilentlyContinue
            Write-StatusLine "Domain Trust" $(if ($dcTest) { "Secure" } else { "Broken" }) $(if ($dcTest) { "OK" } else { "ERROR" })

            # Try to get domain controller info (requires the ActiveDirectory module)
            if (Get-Command Get-ADDomainController -ErrorAction SilentlyContinue) {
                $dc = Get-ADDomainController -Discover -Service PrimaryDC -ErrorAction SilentlyContinue
                if ($dc) {
                    Write-StatusLine "Primary DC" $dc.Name "OK"
                }
            }
            else {
                Write-StatusLine "DC Discovery" "AD Module not available" "WARNING"
            }
        }

        $script:SysHawkData.ActiveDirectory = @{
            Domain = $domain
            DomainRole = $domainRole
            PartOfDomain = [bool]$computerSystem.PartOfDomain
            CurrentUser = $currentUser.Name
            DomainTrust = $dcTest
        }
    }
    catch {
        Write-StatusLine "AD Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-ServiceIntelligence {
    Write-SectionHeader "Service Intelligence" "⚙️"

    try {
        $criticalServices = @(
            "Spooler", "BITS", "Themes", "AudioSrv", "Dhcp", "Dnscache",
            "EventLog", "PlugPlay", "RpcSs", "Schedule", "Winmgmt"
        )

        $serviceData = @()
        foreach ($serviceName in $criticalServices) {
            $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($service) {
                $status = if ($service.Status -eq "Running") { "OK" } else { "WARNING" }
                Write-StatusLine $service.DisplayName $service.Status $status

                $serviceData += @{
                    Name = $service.Name
                    DisplayName = $service.DisplayName
                    Status = $service.Status.ToString()
                    StartType = $service.StartType.ToString()
                }
            }
        }

        # Count of all services by status
        $allServices = Get-Service
        $runningCount = @($allServices | Where-Object { $_.Status -eq "Running" }).Count
        $stoppedCount = @($allServices | Where-Object { $_.Status -eq "Stopped" }).Count

        Write-StatusLine "Total Services" "$runningCount running, $stoppedCount stopped" "INFO"

        $script:SysHawkData.Services = @{
            CriticalServices = $serviceData
            TotalRunning = $runningCount
            TotalStopped = $stoppedCount
        }
    }
    catch {
        Write-StatusLine "Service Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-SystemHealth {
    Write-SectionHeader "System Health" "🔄"

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $lastBoot = $os.LastBootUpTime
        $uptime = (Get-Date) - $lastBoot

        Write-StatusLine "System Uptime" "$($uptime.Days) days, $($uptime.Hours) hours" "INFO"
        Write-StatusLine "OS Version" "$($os.Caption) $($os.Version)" "INFO"
        Write-StatusLine "Last Boot" $lastBoot.ToString() "INFO"

        # Check for pending reboot
        $pendingReboot = $false
        $rebootReasons = @()

        # Check Windows Update
        if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") {
            $pendingReboot = $true
            $rebootReasons += "Windows Update"
        }

        # Check Component Based Servicing
        if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") {
            $pendingReboot = $true
            $rebootReasons += "Component Servicing"
        }

        # Check pending file rename operations
        if (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue) {
            $pendingReboot = $true
            $rebootReasons += "File Operations"
        }

        Write-StatusLine "Pending Reboot" $(if ($pendingReboot) { "Yes ($($rebootReasons -join ', '))" } else { "No" }) $(if ($pendingReboot) { "WARNING" } else { "OK" })

        $script:SysHawkData.SystemHealth = @{
            UptimeDays = $uptime.Days
            OSVersion = "$($os.Caption) $($os.Version)"
            LastBoot = $lastBoot
            PendingReboot = $pendingReboot
            RebootReasons = $rebootReasons
        }
    }
    catch {
        Write-StatusLine "System Health Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}

function Get-EventLogIntelligence {
    Write-SectionHeader "Event Log Intelligence" "📝"

    if ($QuickScan) {
        Write-StatusLine "Event Log Analysis" "Skipped (Quick Scan mode)" "INFO"
        return
    }

    try {
        $timeFrame = (Get-Date).AddHours(-24)

        # System errors
        $systemErrors = Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=$timeFrame} -MaxEvents 50 -ErrorAction SilentlyContinue
        $systemErrorCount = @($systemErrors).Count

        # Application errors
        $appErrors = Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=$timeFrame} -MaxEvents 50 -ErrorAction SilentlyContinue
        $appErrorCount = @($appErrors).Count

        $sysDisplay = if ($systemErrorCount -ge 50) { "50+" } else { "$systemErrorCount" }
        $appDisplay = if ($appErrorCount -ge 50) { "50+" } else { "$appErrorCount" }
        Write-StatusLine "System Errors (24h)" "$sysDisplay events" $(if ($systemErrorCount -gt 10) { "WARNING" } else { "OK" })
        Write-StatusLine "Application Errors (24h)" "$appDisplay events" $(if ($appErrorCount -gt 20) { "WARNING" } else { "OK" })

        # Top error sources
        if ($systemErrors) {
            $topSystemSource = $systemErrors | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 1
            Write-StatusLine "Top System Error Source" "$($topSystemSource.Name) ($($topSystemSource.Count) events)" "INFO"
        }

        $script:SysHawkData.EventLogs = @{
            SystemErrors24h = $systemErrorCount
            ApplicationErrors24h = $appErrorCount
            TimeFrame = $timeFrame
        }
    }
    catch {
        Write-StatusLine "Event Log Collection" "Failed: $($_.Exception.Message)" "ERROR"
    }
}
#endregion

#region Alerts and Dashboard
function Show-CriticalAlerts {
    Write-Host ""
    Write-Host "    🚨 ══════ CRITICAL ALERTS ══════" -ForegroundColor Red
    $alertsFound = $false

    # Check for critical conditions
    if ($script:SysHawkData.Disks) {
        $criticalDisks = $script:SysHawkData.Disks | Where-Object { $_.PercentFree -lt 10 }
        foreach ($disk in $criticalDisks) {
            Write-Host "    ├─ [!] CRITICAL: Drive $($disk.Drive) only $($disk.PercentFree)% free!" -ForegroundColor Red
            $alertsFound = $true
        }
    }

    if ($script:SysHawkData.Memory -and $script:SysHawkData.Memory.PercentUsed -gt 90) {
        Write-Host "    ├─ [!] CRITICAL: Memory usage at $($script:SysHawkData.Memory.PercentUsed)%!" -ForegroundColor Red
        $alertsFound = $true
    }

    if ($script:SysHawkData.Security -and $script:SysHawkData.Security.DefenderEnabled -eq $false) {
        Write-Host "    ├─ [!] CRITICAL: Windows Defender real-time protection is disabled!" -ForegroundColor Red
        $alertsFound = $true
    }

    if ($script:SysHawkData.SystemHealth -and $script:SysHawkData.SystemHealth.PendingReboot) {
        Write-Host "    ├─ [!] WARNING: System requires reboot ($($script:SysHawkData.SystemHealth.RebootReasons -join ', '))" -ForegroundColor Yellow
        $alertsFound = $true
    }

    if (-not $alertsFound) {
        Write-Host "    ├─ [+] No critical alerts detected" -ForegroundColor Green
    }
}

function Show-SystemHealthDashboard {
    Write-SectionHeader "System Health Dashboard" "📊"

    # Calculate overall health score
    $healthScore = 100
    $issues = @()

    # Disk health impact
    if ($script:SysHawkData.Disks) {
        $criticalDisks = @($script:SysHawkData.Disks | Where-Object { $_.PercentFree -lt 10 })
        $warningDisks = @($script:SysHawkData.Disks | Where-Object { $_.PercentFree -lt 20 -and $_.PercentFree -ge 10 })
        $healthScore -= ($criticalDisks.Count * 20) + ($warningDisks.Count * 10)
        if ($criticalDisks.Count -gt 0) { $issues += "Critical disk space" }
    }

    # Memory health impact
    if ($script:SysHawkData.Memory -and $script:SysHawkData.Memory.PercentUsed -gt 80) {
        $healthScore -= if ($script:SysHawkData.Memory.PercentUsed -gt 90) { 25 } else { 15 }
        $issues += "High memory usage"
    }

    # Network health impact
    if ($script:SysHawkData.Network) {
        if (-not $script:SysHawkData.Network.InternetAccess) { $healthScore -= 20; $issues += "No internet access" }
        if (-not $script:SysHawkData.Network.DNSConnectivity) { $healthScore -= 15; $issues += "DNS connectivity issues" }
    }

    # Security health impact
    if ($script:SysHawkData.Security -and $script:SysHawkData.Security.DefenderEnabled -eq $false) {
        $healthScore -= 15
        $issues += "Real-time protection disabled"
    }

    # Pending reboot impact
    if ($script:SysHawkData.SystemHealth -and $script:SysHawkData.SystemHealth.PendingReboot) {
        $healthScore -= 10
        $issues += "Pending reboot required"
    }

    # Ensure health score doesn't go negative
    $healthScore = [math]::Max(0, $healthScore)

    # Display health meter
    Write-Host "    ├─ Overall System Health " -NoNewline -ForegroundColor Gray
    $healthColor = if ($healthScore -ge 80) { "Green" } elseif ($healthScore -ge 60) { "Yellow" } else { "Red" }
    Write-ProgressBar $healthScore 20 $healthColor

    # Display component status grid ([?] = data unavailable)
    Write-Host ""
    Write-Host "    ├─ Component Status:" -ForegroundColor Gray

    $components = @(
        @{ Name = "Disk Space"; Status = if (-not $script:SysHawkData.Disks) { "[?]" } elseif ($script:SysHawkData.Disks | Where-Object { $_.PercentFree -lt 20 }) { "[!]" } else { "[+]" } },
        @{ Name = "Memory"; Status = if (-not $script:SysHawkData.Memory) { "[?]" } elseif ($script:SysHawkData.Memory.PercentUsed -gt 80) { "[!]" } else { "[+]" } },
        @{ Name = "Network"; Status = if (-not $script:SysHawkData.Network) { "[?]" } elseif ($script:SysHawkData.Network.InternetAccess) { "[+]" } else { "[X]" } },
        @{ Name = "Security"; Status = if (-not $script:SysHawkData.Security) { "[?]" } elseif ($script:SysHawkData.Security.DefenderEnabled) { "[+]" } else { "[!]" } },
        @{ Name = "Services"; Status = if (-not $script:SysHawkData.Services) { "[?]" } elseif ($script:SysHawkData.Services.CriticalServices | Where-Object { $_.Status -ne "Running" }) { "[!]" } else { "[+]" } },
        @{ Name = "Updates"; Status = if (-not $script:SysHawkData.SystemHealth) { "[?]" } elseif ($script:SysHawkData.SystemHealth.PendingReboot) { "[!]" } else { "[+]" } }
    )

    for ($i = 0; $i -lt $components.Count; $i += 3) {
        Write-Host "    |  " -NoNewline -ForegroundColor Gray
        for ($j = 0; $j -lt 3 -and ($i + $j) -lt $components.Count; $j++) {
            $comp = $components[$i + $j]
            $color = switch ($comp.Status) {
                "[+]" { "Green" }
                "[!]" { "Yellow" }
                "[?]" { "DarkGray" }
                default { "Red" }
            }
            Write-Host ("$($comp.Status) $($comp.Name)".PadRight(18)) -NoNewline -ForegroundColor $color
        }
        Write-Host ""
    }

    # Show top issues if any
    if ($issues.Count -gt 0) {
        Write-Host ""
        Write-Host "    ├─ Issues requiring attention:" -ForegroundColor Yellow
        foreach ($issue in $issues) {
            Write-Host "    |  • $issue" -ForegroundColor Yellow
        }
    }
}
#endregion

#region Main Execution
function Invoke-SysHawkHunt {
    Show-SysHawkBanner

    # Execute intelligence gathering
    Get-DiskIntelligence
    Get-MemoryIntelligence
    Get-NetworkIntelligence
    Get-SecurityIntelligence
    Get-ADIntelligence
    Get-ServiceIntelligence
    Get-SystemHealth
    Get-EventLogIntelligence

    # Show critical alerts
    Show-CriticalAlerts

    # Show health dashboard
    Show-SystemHealthDashboard

    # Summary
    $scanDuration = ((Get-Date) - $script:StartTime).TotalSeconds
    Write-SectionHeader "Hunt Complete" "🎯"
    Write-StatusLine "Scan Duration" "$([math]::Round($scanDuration, 2)) seconds" "OK"
    Write-StatusLine "Target System" $env:COMPUTERNAME "OK"
    Write-StatusLine "Data Points Collected" $script:SysHawkData.Keys.Count "OK"

    # Export JSON if requested
    if ($ExportJson) {
        try {
            $jsonPath = Join-Path $ExportPath "SysHawk_$($env:COMPUTERNAME)_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
            $script:SysHawkData | ConvertTo-Json -Depth 10 | Out-File -FilePath $jsonPath -Encoding UTF8
            Write-StatusLine "JSON Export" $jsonPath "OK"
        }
        catch {
            Write-StatusLine "JSON Export" "Failed: $($_.Exception.Message)" "ERROR"
        }
    }

    Write-Host ""
    Write-Host "    ═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host "     🦅 SysHawk Hunt Complete - System Intelligence Gathered 🎯    " -ForegroundColor Green
    Write-Host "    ═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host ""
}

# Execute the hunt
Invoke-SysHawkHunt
#endregion
