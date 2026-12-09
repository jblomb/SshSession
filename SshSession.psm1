#Requires -Version 7.0

$script:AskPassPath = Join-Path $PSScriptRoot 'ssh-askpass.cmd'
$script:OriginalSshEnv = $null

#region Private Functions

function Set-SshAskpassEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCredential]$Credential
    )

    # Store original values for restoration
    $script:OriginalSshEnv = @{
        SSH_ASKPASS             = $env:SSH_ASKPASS
        DISPLAY                 = $env:DISPLAY
        SSH_CREDENTIAL_PASSWORD = $env:SSH_CREDENTIAL_PASSWORD
        SSH_ASKPASS_REQUIRE     = $env:SSH_ASKPASS_REQUIRE
    }

    $env:SSH_ASKPASS = $script:AskPassPath
    $env:DISPLAY = 'required_for_askpass'
    $env:SSH_CREDENTIAL_PASSWORD = $Credential.GetNetworkCredential().Password
    $env:SSH_ASKPASS_REQUIRE = 'force'
}

function Remove-SshAskpassEnvironment {
    [CmdletBinding()]
    param()

    if (-not $script:OriginalSshEnv) {
        return
    }

    foreach ($var in $script:OriginalSshEnv.Keys) {
        if ($null -eq $script:OriginalSshEnv[$var]) {
            Remove-Item "Env:$var" -ErrorAction SilentlyContinue
        }
        else {
            Set-Item "Env:$var" -Value $script:OriginalSshEnv[$var]
        }
    }

    $script:OriginalSshEnv = $null
}

function Get-SshSessionInfo {
    <# Extracts ComputerName, UserName, Port, and stored Credential from an existing PSSession. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Runspaces.PSSession]$Session
    )

    $computerName = $Session.ComputerName
    $userName = $Session.Runspace.ConnectionInfo.UserName

    try {
        $sessionPort = $Session.Runspace.ConnectionInfo.Port
        # SSHConnectionInfo uses 0 when no port was explicitly supplied. Preserve that
        # sentinel so OpenSSH can resolve Port from its config (or default to 22).
        $port = if ($sessionPort -gt 0) { $sessionPort } else { 0 }
    }
    catch {
        $port = 0
    }

    # Extract stored credential if present (attached by New-SshSession)
    $credential = $null
    if ($Session.PSObject.Properties['Credential']) {
        $credential = $Session.Credential
    }

    return @{
        ComputerName = $computerName
        UserName     = $userName
        Port         = $port
        Credential   = $credential
    }
}

function Copy-SshSession {
    <#
        Replaces the internals of an existing PSSession with those from a new session
        using reflection. This updates the caller's session variable in-place so it
        points to a working connection without requiring reassignment.

        The original session's Id and Name are preserved so the variable
        identity stays consistent from the caller's perspective. InstanceId is
        a read-only computed property (returns Runspace.InstanceId) and will
        reflect the new connection's value after repair.

        Note: The updated session will not appear in Get-PSSession since the session
        registry still tracks the original (now-hollow) entry. This is acceptable for
        sessions managed by the caller's variable, and all objects are cleaned up when
        the PowerShell process exits.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Runspaces.PSSession]$OldSession,

        [Parameter(Mandatory)]
        [System.Management.Automation.Runspaces.PSSession]$NewSession
    )

    $type = [System.Management.Automation.Runspaces.PSSession]

    # Preserve identity fields
    $oldId = $OldSession.Id
    $oldName = $OldSession.Name

    # Copy all fields from new session to old session
    foreach ($field in $type.GetFields('NonPublic,Instance')) {
        try {
            $field.SetValue($OldSession, $field.GetValue($NewSession))
        }
        catch {
            Write-Verbose "Could not copy field '$($field.Name)': $_"
        }
    }

    # Restore identity fields so the caller's variable looks the same
    # Note: InstanceId is not restored because it is a read-only computed property
    # that returns Runspace.InstanceId -- there is no backing field to set.
    $identityFields = @{
        '<Id>k__BackingField'   = $oldId
        '<Name>k__BackingField' = $oldName
    }

    foreach ($entry in $identityFields.GetEnumerator()) {
        $field = $type.GetField($entry.Key, 'NonPublic,Instance')
        if ($field) {
            $field.SetValue($OldSession, $entry.Value)
        }
        else {
            Write-Verbose "Identity field '$($entry.Key)' not found. .NET runtime may have changed backing field names."
        }
    }

    Write-Verbose "Refreshed session '$oldName' (Id: $oldId) with connection from session $($NewSession.Id)."

    # Preserve stored credential (NoteProperty attached by New-SshSession)
    if ($NewSession.PSObject.Properties['Credential']) {
        if ($OldSession.PSObject.Properties['Credential']) {
            $OldSession.Credential = $NewSession.Credential
        }
        else {
            $OldSession | Add-Member -NotePropertyName 'Credential' -NotePropertyValue $NewSession.Credential -Force
        }
    }
}

function Repair-SshSession {
    <#
        Repairs a broken PSSession in-place by creating a new session and transplanting
        its internals into the existing session object via Copy-SshSession. Optionally
        updates the stored credential on the session.

        Throws if the repair itself fails (e.g. the server is unreachable).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter(Mandatory)]
        [PSCredential]$EffectiveCredential,

        [Parameter()]
        [PSCredential]$ExplicitCredential,

        [Parameter()]
        [switch]$SkipTest,

        [Parameter()]
        [int]$TestTimeoutSeconds = 30
    )

    Write-Verbose "Repairing session to '$($Session.ComputerName)' in-place."
    $repairParams = @{
        Session            = $Session
        Credential         = $EffectiveCredential
        SkipTest           = $SkipTest
        TestTimeoutSeconds = $TestTimeoutSeconds
    }
    $repairedSession = New-SshSession @repairParams
    Copy-SshSession -OldSession $Session -NewSession $repairedSession

    # Update stored credential if an explicit override was provided
    if ($ExplicitCredential) {
        $Session | Add-Member -NotePropertyName 'Credential' -NotePropertyValue $ExplicitCredential -Force
    }
}

function Invoke-SshProbe {
    <#
        Runs an encoded PowerShell command through native SSH with timeout and
        askpass handling. Returns probe metadata instead of writing success or
        failure output, allowing callers to interpret their own response marker.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [Parameter(Mandatory)]
        [string]$Script,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter()]
        [string]$UserName,

        [Parameter(Mandatory)]
        [int]$TimeoutSeconds,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port
    )

    $effectiveUserName = if ($Credential) { $Credential.UserName } elseif ($UserName) { $UserName } else { $null }
    $sshTarget = if ($effectiveUserName) { "$effectiveUserName@$ComputerName" } else { $ComputerName }

    $bytes = [System.Text.Encoding]::Unicode.GetBytes($Script)
    $encodedCommand = [Convert]::ToBase64String($bytes)

    $sshArguments = @(
        '-o', 'StrictHostKeyChecking=no'
        '-o', "ConnectTimeout=$TimeoutSeconds"
    )

    if ($Credential) {
        $sshArguments += @(
            '-o', 'PreferredAuthentications=password'
            '-o', 'PubkeyAuthentication=no'
        )
    }

    if ($PSBoundParameters.ContainsKey('Port')) {
        $sshArguments += @('-p', $Port)
    }

    $sshArguments += @('--', $sshTarget, "pwsh -e $encodedCommand")
    $jobScript = {
        param([string[]]$SshArguments)
        & ssh @SshArguments 2>&1
    }

    $job = $null
    try {
        if ($Credential) {
            Set-SshAskpassEnvironment -Credential $Credential
        }

        $job = Start-Job -ScriptBlock $jobScript -ArgumentList (,$sshArguments)
        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds

        if (-not $completed) {
            return [PSCustomObject]@{
                TimedOut    = $true
                Output      = @()
                Exception   = $null
                SshArguments = $sshArguments
            }
        }

        return [PSCustomObject]@{
            TimedOut    = $false
            Output      = @(Receive-Job -Job $job 2>&1)
            Exception   = $null
            SshArguments = $sshArguments
        }
    }
    catch {
        return [PSCustomObject]@{
            TimedOut    = $false
            Output      = @()
            Exception   = $_.Exception
            SshArguments = $sshArguments
        }
    }
    finally {
        if ($Credential) {
            Remove-SshAskpassEnvironment
        }
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-SshComputerUptime {
    <# Returns whole seconds since the remote OS booted, or $null when the probe fails. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter()]
        [string]$UserName,

        [Parameter(Mandatory)]
        [int]$TimeoutSeconds,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port
    )

    $uptimeMarker = 'SSHSESSION_UPTIME_MS:'
    $probeParams = @{
        ComputerName   = $ComputerName
        Script         = "Write-Output ('$uptimeMarker' + [Environment]::TickCount64)"
        TimeoutSeconds = $TimeoutSeconds
    }

    if ($Credential) {
        $probeParams['Credential'] = $Credential
    }
    elseif ($UserName) {
        $probeParams['UserName'] = $UserName
    }

    if ($PSBoundParameters.ContainsKey('Port')) {
        $probeParams['Port'] = $Port
    }

    $probe = Invoke-SshProbe @probeParams
    Write-Verbose "Testing SSH connection and OS uptime: ssh $($probe.SshArguments -join ' ')"

    if ($probe.TimedOut) {
        Write-Warning "SSH uptime probe to '$ComputerName' timed out after $TimeoutSeconds seconds."
        return $null
    }

    if ($probe.Exception) {
        Write-Warning "SSH uptime probe to '$ComputerName' failed: $($probe.Exception.Message)"
        return $null
    }

    foreach ($line in $probe.Output) {
        $text = $line.ToString().Trim()
        if ($text -match "^$([regex]::Escape($uptimeMarker))(\d+)$") {
            Write-Verbose "SSH uptime probe to '$ComputerName' succeeded."
            return [long]([math]::Floor(([long]$Matches[1]) / 1000))
        }
    }

    $resultText = ($probe.Output | Out-String).Trim()
    Write-Warning "SSH uptime probe to '$ComputerName' returned no valid uptime value.`n    $resultText"
    return $null
}

#endregion Private Functions

#region Public Functions

function Test-SshConnection {
    <#
    .SYNOPSIS
        Tests SSH connectivity to a remote host with timeout protection.
    
    .DESCRIPTION
        Performs a quick SSH connection test by executing a simple PowerShell command
        on the remote host. Uses a background job with timeout to prevent hanging
        on unreachable hosts. Honors host settings such as Port and ProxyJump from
        your SSH config unless the corresponding command-line setting is supplied.

        This validates native SSH command execution and the availability of pwsh on
        the remote host. It does not validate the PowerShell SSH subsystem used by
        New-PSSession.
    
    .PARAMETER ComputerName
        The hostname or IP address to test. This should match a host entry in your
        SSH config if using bastion/ProxyJump configurations.
    
    .PARAMETER Credential
        Optional PSCredential object for password-based authentication.
    
    .PARAMETER UserName
        Optional username for key-based authentication.
    
    .PARAMETER TimeoutSeconds
        Maximum seconds to wait for connection. Defaults to 30.
    
    .PARAMETER Port
        SSH port. When omitted, OpenSSH uses the matching SSH config value or its
        default port of 22.
    
    .EXAMPLE
        Test-SshConnection -ComputerName server01
        # Returns $true if connection succeeds
    
    .EXAMPLE
        if (Test-SshConnection -ComputerName server01 -TimeoutSeconds 10) {
            $session = New-SshSession -ComputerName server01
        }
    
    .EXAMPLE
        Test-SshConnection -ComputerName customer-server -Credential $cred
        # Tests connection with password authentication through any configured bastion hops
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$ComputerName,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter()]
        [string]$UserName,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port
    )

    function Format-SshError {
        param([string]$Message, [string]$Detail)
        $indented = ($Detail.Trim() -split "`n" | ForEach-Object { "    $($_.Trim())" }) -join "`n"
        return "$Message`n$indented"
    }

    $probeParams = @{
        ComputerName   = $ComputerName
        Script         = "Return 'OK!'"
        TimeoutSeconds = $TimeoutSeconds
    }

    if ($Credential) {
        $probeParams['Credential'] = $Credential
    }
    elseif ($UserName) {
        $probeParams['UserName'] = $UserName
    }

    if ($PSBoundParameters.ContainsKey('Port')) {
        $probeParams['Port'] = $Port
    }

    $probe = Invoke-SshProbe @probeParams
    Write-Verbose "Testing SSH connection: ssh $($probe.SshArguments -join ' ')"

    if ($probe.TimedOut) {
        Write-Warning "SSH connection to '$ComputerName' timed out after $TimeoutSeconds seconds."
        return $false
    }

    if ($probe.Exception) {
        Write-Warning (Format-SshError "SSH connection to '$ComputerName' failed:" $probe.Exception.Message)
        return $false
    }

    $resultText = ($probe.Output | Out-String).Trim()
    if ($probe.Output -contains 'OK!') {
        Write-Verbose "SSH connection to '$ComputerName' succeeded."
        return $true
    }

    Write-Warning (Format-SshError "SSH connection to '$ComputerName' failed:" $resultText)
    return $false
}

function New-SshSession {
    <#
    .SYNOPSIS
        Creates a new PSSession over SSH with optional credential support.
    
    .DESCRIPTION
        Wraps New-PSSession for SSH connections, adding support for PSCredential objects
        by configuring SSH_ASKPASS automatically. Returns a standard PSSession that works
        with all native PowerShell remoting cmdlets.
        
        When a credential is provided, it is stored on the session object as a NoteProperty
        so that other functions can automatically repair the session without requiring the
        credential to be passed again.
        
        By default, tests connectivity before creating the session to avoid hanging on
        unreachable hosts. Use -SkipTest to bypass this check.
        
        Can also accept an existing PSSession via -Session to create a fresh replacement
        session using the same connection details. This is useful for repairing broken or
        disconnected sessions. The old session is removed automatically.
    
    .PARAMETER ComputerName
        The hostname or IP address of the remote computer.
    
    .PARAMETER Session
        An existing PSSession to replace. Connection details (ComputerName, UserName, Port)
        are extracted from the session. If the session has a stored credential and -Credential
        is not provided, the stored credential is used automatically. The old session is
        removed after the new one is created.
    
    .PARAMETER Credential
        Optional PSCredential object. If not specified, SSH will use default key-based authentication.
    
    .PARAMETER UserName
        Optional username. If Credential is provided, the username from the credential is used instead.
    
    .PARAMETER Port
        SSH port. When omitted, uses the port explicitly stored on the original session,
        an SSH config value, or OpenSSH's default port of 22.
    
    .PARAMETER Options
        Additional SSH options as a hashtable, passed to New-PSSession -Options.
    
    .PARAMETER SkipTest
        Skip the connectivity test before creating the session. Use when you're confident
        the host is reachable or when the test overhead is undesirable.
    
    .PARAMETER TestTimeoutSeconds
        Timeout for the connectivity test. Defaults to 30 seconds. Ignored if -SkipTest is specified.
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -Credential (Get-Credential)
        Invoke-Command -Session $session -ScriptBlock { Get-Process }
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -UserName admin
        # Uses SSH key authentication for 'admin' user
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -SkipTest
        # Skips connectivity test for faster session creation
    
    .EXAMPLE
        $session = New-SshSession -Session $session -Credential $cred
        # Repairs a broken session by creating a fresh one with the same connection details
    #>
    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    [OutputType([System.Management.Automation.Runspaces.PSSession])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ComputerName')]
        [string]$ComputerName,

        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Session')]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter(Position = 1)]
        [PSCredential]$Credential,

        [Parameter(ParameterSetName = 'ComputerName')]
        [string]$UserName,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter()]
        [hashtable]$Options,

        [Parameter()]
        [switch]$SkipTest,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$TestTimeoutSeconds = 30
    )

    $hasPort = $PSBoundParameters.ContainsKey('Port')

    # If Session is provided, extract connection info and remove the old session
    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        $info = Get-SshSessionInfo -Session $Session
        $ComputerName = $info.ComputerName

        if (-not $hasPort -and $info.Port -gt 0) {
            $Port = $info.Port
            $hasPort = $true
        }

        # Fall back to stored credential if no explicit credential provided
        if (-not $Credential -and $info.Credential) {
            $Credential = $info.Credential
            Write-Verbose "Using stored credential from session for '$ComputerName'."
        }

        if (-not $Credential -and $info.UserName) {
            $UserName = $info.UserName
        }

        Write-Verbose "Replacing session to '$ComputerName' (Id: $($Session.Id))."
        Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
    }

    # Test connectivity first unless skipped
    if (-not $SkipTest) {
        $testParams = @{
            ComputerName   = $ComputerName
            TimeoutSeconds = $TestTimeoutSeconds
        }

        if ($hasPort) {
            $testParams['Port'] = $Port
        }

        if ($Credential) {
            $testParams['Credential'] = $Credential
        }
        elseif ($UserName) {
            $testParams['UserName'] = $UserName
        }

        if (-not (Test-SshConnection @testParams)) {
            throw "SSH connection test to '$ComputerName' failed. Use -Verbose for details or -SkipTest to bypass."
        }
    }

    $portDescription = if ($hasPort) { "port $Port" } else { 'the SSH-configured/default port' }
    Write-Verbose "Creating SSH session to '$ComputerName' on $portDescription."

    $sessionParams = @{
        HostName = $ComputerName
    }

    if ($hasPort) {
        $sessionParams['Port'] = $Port
    }

    if ($Options) {
        $sessionParams['Options'] = $Options.Clone()
    }

    if ($Credential) {
        $sessionParams['UserName'] = $Credential.UserName
        
        # Force password-only auth to prevent key fallback
        $sshOptions = @{
            PreferredAuthentications = 'password'
            PubkeyAuthentication     = 'no'
        }

        # Merge with any user-provided options (user options take precedence)
        if ($sessionParams['Options']) {
            foreach ($key in $sshOptions.Keys) {
                if (-not $sessionParams['Options'].ContainsKey($key)) {
                    $sessionParams['Options'][$key] = $sshOptions[$key]
                }
            }
        }
        else {
            $sessionParams['Options'] = $sshOptions
        }

        try {
            Set-SshAskpassEnvironment -Credential $Credential

            $newSession = New-PSSession @sessionParams
            $newSession | Add-Member -NotePropertyName 'Credential' -NotePropertyValue $Credential -Force
            $newSession
        }
        finally {
            Remove-SshAskpassEnvironment
        }
    }
    else {
        if ($UserName) {
            $sessionParams['UserName'] = $UserName
        }
        New-PSSession @sessionParams
    }
}

function Invoke-SshCommand {
    <#
    .SYNOPSIS
        Invokes a command on a remote computer over SSH.
    
    .DESCRIPTION
        Convenience wrapper around Invoke-Command for SSH sessions. Supports credential-based
        authentication for one-liner scenarios. If a session is not provided but credentials are,
        creates an ephemeral session for the command.
        
        When -Session is the only connection parameter, the existing session is used directly
        for command execution. If the session is visibly broken (State is not 'Opened') and has
        a stored credential (or an explicit -Credential is provided), it is repaired in-place
        before the command runs. If the session appears healthy but fails with a transport error
        (e.g. the server restarted but the session still reports 'Opened'), the session is
        repaired in-place and the command is retried once automatically. Non-transport errors
        are not retried as they indicate real command failures, not stale connections.
        
        The repair updates the caller's session variable via reflection, so it remains usable
        after the command completes.
    
    .PARAMETER ComputerName
        The hostname or IP address of the remote computer. Required if Session is not provided.
    
    .PARAMETER Session
        An existing PSSession to use for command execution. When used alone, the session is
        used as-is. If a transport error occurs and credentials are available, the session is
        repaired and the command retried automatically.
    
    .PARAMETER Credential
        Optional PSCredential for authentication. Creates an ephemeral session if Session is not provided.
    
    .PARAMETER ScriptBlock
        (Alias: Command) The script block to execute on the remote computer.
    
    .PARAMETER ArgumentList
        Arguments to pass to the script block.
    
    .PARAMETER UserName
        Optional username for key-based authentication when Credential is not provided.
    
    .PARAMETER Port
        SSH port. When omitted, OpenSSH uses the matching SSH config value or its
        default port of 22.
    
    .PARAMETER SkipTest
        Skip the connectivity test before creating the session.
    
    .PARAMETER TestTimeoutSeconds
        Timeout for the connectivity test. Defaults to 30 seconds. Ignored if -SkipTest is specified.
    
    .EXAMPLE
        Invoke-SshCommand -ComputerName server01 -Credential $cred -ScriptBlock { Get-Service W32Time }
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -Credential $cred
        Invoke-SshCommand -Session $session -ScriptBlock { Get-Process | Select-Object -First 5 }
    #>
    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ComputerName')]
        [string]$ComputerName,

        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Session')]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter(ParameterSetName = 'ComputerName')]
        [Parameter(ParameterSetName = 'Session')]
        [PSCredential]$Credential,

        [Parameter(Mandatory, Position = 1)]
        [Alias('Command')]
        [scriptblock]$ScriptBlock,

        [Parameter()]
        [object[]]$ArgumentList,

        [Parameter(ParameterSetName = 'ComputerName')]
        [string]$UserName,

        [Parameter(ParameterSetName = 'ComputerName')]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter()]
        [switch]$SkipTest,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$TestTimeoutSeconds = 30
    )

    $invokeParams = @{
        ScriptBlock = $ScriptBlock
    }

    if ($ArgumentList) {
        $invokeParams['ArgumentList'] = $ArgumentList
    }

    $ephemeralSession = $null

    try {
        if ($PSCmdlet.ParameterSetName -eq 'Session') {
            # Resolve credential: explicit parameter > stored on session
            $effectiveCredential = if ($Credential) { $Credential }
            elseif ($Session.PSObject.Properties['Credential']) { $Session.Credential }
            else { $null }

            if ($effectiveCredential -and $Session.State -ne 'Opened') {
                # Repair the session proactively when it is visibly broken
                Write-Verbose "Session to '$($Session.ComputerName)' is in state '$($Session.State)'. Repairing in-place before invoking command."
                Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
            }

            $invokeParams['Session'] = $Session

            try {
                Invoke-Command @invokeParams
            }
            catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
                # Session appeared healthy but the transport is dead (e.g. server restarted
                # while session still reported 'Opened'). Repair and retry once.
                if ($effectiveCredential) {
                    Write-Verbose "Transport error on session to '$($Session.ComputerName)': $_. Repairing in-place and retrying."
                    Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
                    $invokeParams['Session'] = $Session
                    Invoke-Command @invokeParams
                }
                else {
                    throw
                }
            }
        }
        else {
            Write-Verbose "Invoking command on '$ComputerName'."
            
            $sessionParams = @{
                ComputerName       = $ComputerName
                SkipTest           = $SkipTest
                TestTimeoutSeconds = $TestTimeoutSeconds
            }

            if ($PSBoundParameters.ContainsKey('Port')) {
                $sessionParams['Port'] = $Port
            }

            if ($Credential) {
                $sessionParams['Credential'] = $Credential
            }
            elseif ($UserName) {
                $sessionParams['UserName'] = $UserName
            }

            $ephemeralSession = New-SshSession @sessionParams
            $invokeParams['Session'] = $ephemeralSession
            Invoke-Command @invokeParams
        }
    }
    finally {
        if ($ephemeralSession) {
            Remove-PSSession $ephemeralSession -ErrorAction SilentlyContinue
        }
    }
}

function Send-SshFile {
    <#
    .SYNOPSIS
        Copies files to a remote computer over an SSH session.
    
    .DESCRIPTION
        Wraps Copy-Item -ToSession for SSH-based file transfers. Supports credential-based
        authentication for one-liner scenarios.
        
        When using an existing session, the function handles stale connections transparently.
        If the session is visibly broken, it is repaired before the transfer. If the session
        appears healthy but fails with a transport error, it is repaired and the transfer
        retried once automatically. Non-transport errors are not retried.
    
    .PARAMETER Path
        Local path(s) of files or folders to send.
    
    .PARAMETER Destination
        Destination path on the remote computer.
    
    .PARAMETER ComputerName
        The hostname or IP address of the remote computer. Required if Session is not provided.
    
    .PARAMETER Session
        An existing PSSession to use. When used alone, the session is used directly.
        When combined with -Credential, the session is repaired in-place first if it is
        not in the 'Opened' state, so the caller's variable remains usable afterward.
    
    .PARAMETER Credential
        Optional PSCredential for authentication.
    
    .PARAMETER UserName
        Optional username for key-based authentication.
    
    .PARAMETER Port
        SSH port. When omitted, OpenSSH uses the matching SSH config value or its
        default port of 22.
    
    .PARAMETER Recurse
        Copy directories recursively.
    
    .PARAMETER Force
        Overwrite existing files.
    
    .PARAMETER SkipTest
        Skip the connectivity test before creating the session.
    
    .PARAMETER TestTimeoutSeconds
        Timeout for the connectivity test. Defaults to 30 seconds. Ignored if -SkipTest is specified.
    
    .EXAMPLE
        Send-SshFile -Path .\config.json -Destination /etc/myapp/ -ComputerName server01 -Credential $cred
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -Credential $cred
        Send-SshFile -Path .\scripts\ -Destination /opt/scripts/ -Session $session -Recurse
    
    .EXAMPLE
        Send-SshFile -Path .\config.json -Destination /etc/myapp/ -Session $session -Credential $cred
        # Repairs a broken session before sending files
    #>
    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string[]]$Path,

        [Parameter(Mandatory, Position = 1)]
        [string]$Destination,

        [Parameter(Mandatory, ParameterSetName = 'ComputerName')]
        [string]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter(ParameterSetName = 'ComputerName')]
        [Parameter(ParameterSetName = 'Session')]
        [PSCredential]$Credential,

        [Parameter(ParameterSetName = 'ComputerName')]
        [string]$UserName,

        [Parameter(ParameterSetName = 'ComputerName')]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter()]
        [switch]$Recurse,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$SkipTest,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$TestTimeoutSeconds = 30
    )

    $copyParams = @{
        Path        = $Path
        Destination = $Destination
    }

    if ($Recurse) { $copyParams['Recurse'] = $true }
    if ($Force) { $copyParams['Force'] = $true }

    $ephemeralSession = $null

    try {
        if ($PSCmdlet.ParameterSetName -eq 'Session') {
            # Resolve credential: explicit parameter > stored on session
            $effectiveCredential = if ($Credential) { $Credential }
            elseif ($Session.PSObject.Properties['Credential']) { $Session.Credential }
            else { $null }

            if ($effectiveCredential -and $Session.State -ne 'Opened') {
                Write-Verbose "Session to '$($Session.ComputerName)' is in state '$($Session.State)'. Repairing in-place before sending files."
                Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
            }

            $copyParams['ToSession'] = $Session

            try {
                Copy-Item @copyParams
            }
            catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
                if ($effectiveCredential) {
                    Write-Verbose "Transport error on session to '$($Session.ComputerName)': $_. Repairing in-place and retrying."
                    Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
                    $copyParams['ToSession'] = $Session
                    Copy-Item @copyParams
                }
                else {
                    throw
                }
            }
        }
        else {
            Write-Verbose "Sending file(s) to '$ComputerName'."
            
            $sessionParams = @{
                ComputerName       = $ComputerName
                SkipTest           = $SkipTest
                TestTimeoutSeconds = $TestTimeoutSeconds
            }

            if ($PSBoundParameters.ContainsKey('Port')) {
                $sessionParams['Port'] = $Port
            }

            if ($Credential) {
                $sessionParams['Credential'] = $Credential
            }
            elseif ($UserName) {
                $sessionParams['UserName'] = $UserName
            }

            $ephemeralSession = New-SshSession @sessionParams
            $copyParams['ToSession'] = $ephemeralSession
            Copy-Item @copyParams
        }
    }
    finally {
        if ($ephemeralSession) {
            Remove-PSSession $ephemeralSession -ErrorAction SilentlyContinue
        }
    }
}

function Receive-SshFile {
    <#
    .SYNOPSIS
        Copies files from a remote computer over an SSH session.
    
    .DESCRIPTION
        Wraps Copy-Item -FromSession for SSH-based file transfers. Supports credential-based
        authentication for one-liner scenarios.
        
        When using an existing session, the function handles stale connections transparently.
        If the session is visibly broken, it is repaired before the transfer. If the session
        appears healthy but fails with a transport error, it is repaired and the transfer
        retried once automatically. Non-transport errors are not retried.
    
    .PARAMETER Path
        Remote path(s) of files or folders to receive.
    
    .PARAMETER Destination
        Local destination path.
    
    .PARAMETER ComputerName
        The hostname or IP address of the remote computer. Required if Session is not provided.
    
    .PARAMETER Session
        An existing PSSession to use. When used alone, the session is used directly.
        When combined with -Credential, the session is repaired in-place first if it is
        not in the 'Opened' state, so the caller's variable remains usable afterward.
    
    .PARAMETER Credential
        Optional PSCredential for authentication.
    
    .PARAMETER UserName
        Optional username for key-based authentication.
    
    .PARAMETER Port
        SSH port. When omitted, OpenSSH uses the matching SSH config value or its
        default port of 22.
    
    .PARAMETER Recurse
        Copy directories recursively.
    
    .PARAMETER Force
        Overwrite existing files.
    
    .PARAMETER SkipTest
        Skip the connectivity test before creating the session.
    
    .PARAMETER TestTimeoutSeconds
        Timeout for the connectivity test. Defaults to 30 seconds. Ignored if -SkipTest is specified.
    
    .EXAMPLE
        Receive-SshFile -Path /var/log/myapp.log -Destination .\logs\ -ComputerName server01 -Credential $cred
    
    .EXAMPLE
        $session = New-SshSession -ComputerName server01 -Credential $cred
        Receive-SshFile -Path /etc/myapp/ -Destination .\backup\ -Session $session -Recurse
    
    .EXAMPLE
        Receive-SshFile -Path /var/log/app.log -Destination .\logs\ -Session $session -Credential $cred
        # Repairs a broken session before receiving files
    #>
    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string[]]$Path,

        [Parameter(Mandatory, Position = 1)]
        [string]$Destination,

        [Parameter(Mandatory, ParameterSetName = 'ComputerName')]
        [string]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter(ParameterSetName = 'ComputerName')]
        [Parameter(ParameterSetName = 'Session')]
        [PSCredential]$Credential,

        [Parameter(ParameterSetName = 'ComputerName')]
        [string]$UserName,

        [Parameter(ParameterSetName = 'ComputerName')]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter()]
        [switch]$Recurse,

        [Parameter()]
        [switch]$Force,

        [Parameter()]
        [switch]$SkipTest,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$TestTimeoutSeconds = 30
    )

    $copyParams = @{
        Path        = $Path
        Destination = $Destination
    }

    if ($Recurse) { $copyParams['Recurse'] = $true }
    if ($Force) { $copyParams['Force'] = $true }

    $ephemeralSession = $null

    try {
        if ($PSCmdlet.ParameterSetName -eq 'Session') {
            # Resolve credential: explicit parameter > stored on session
            $effectiveCredential = if ($Credential) { $Credential }
            elseif ($Session.PSObject.Properties['Credential']) { $Session.Credential }
            else { $null }

            if ($effectiveCredential -and $Session.State -ne 'Opened') {
                Write-Verbose "Session to '$($Session.ComputerName)' is in state '$($Session.State)'. Repairing in-place before receiving files."
                Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
            }

            $copyParams['FromSession'] = $Session

            try {
                Copy-Item @copyParams
            }
            catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
                if ($effectiveCredential) {
                    Write-Verbose "Transport error on session to '$($Session.ComputerName)': $_. Repairing in-place and retrying."
                    Repair-SshSession -Session $Session -EffectiveCredential $effectiveCredential -ExplicitCredential $Credential -SkipTest:$SkipTest -TestTimeoutSeconds $TestTimeoutSeconds
                    $copyParams['FromSession'] = $Session
                    Copy-Item @copyParams
                }
                else {
                    throw
                }
            }
        }
        else {
            Write-Verbose "Receiving file(s) from '$ComputerName'."
            
            $sessionParams = @{
                ComputerName       = $ComputerName
                SkipTest           = $SkipTest
                TestTimeoutSeconds = $TestTimeoutSeconds
            }

            if ($PSBoundParameters.ContainsKey('Port')) {
                $sessionParams['Port'] = $Port
            }

            if ($Credential) {
                $sessionParams['Credential'] = $Credential
            }
            elseif ($UserName) {
                $sessionParams['UserName'] = $UserName
            }

            $ephemeralSession = New-SshSession @sessionParams
            $copyParams['FromSession'] = $ephemeralSession
            Copy-Item @copyParams
        }
    }
    finally {
        if ($ephemeralSession) {
            Remove-PSSession $ephemeralSession -ErrorAction SilentlyContinue
        }
    }
}

function Wait-SshComputer {
    <#
    .SYNOPSIS
        Waits for a remote computer to complete a potential restart and ensures the SSH session is working.
    
    .DESCRIPTION
        Acts as a checkpoint after running a command that might restart the remote computer.
        Monitors the connection during a grace period to detect if a shutdown occurs. If the
        server goes down, waits for it to come back online (with optional stability checking)
        and repairs the session in-place so the caller's variable remains usable.
        
        If the server never goes down during the grace period, the function validates the
        supplied session directly before returning. If that validation reveals a stale
        transport, the session is repaired in-place.
        
        The stability check is designed for scenarios like domain controller promotion where
        a server may restart multiple times. When -StableForSeconds is specified, the current
        operating-system boot must be at least that old. Temporary SSH or network failures do
        not reset the requirement; another OS restart naturally resets the reported uptime.
        
        The session is repaired in-place using reflection, so no reassignment is needed. After
        this function returns, the caller's session variable is guaranteed to be working.
    
    .PARAMETER Session
        The existing PSSession to monitor. If a restart is detected, the session is repaired
        in-place so the caller's variable remains usable without reassignment.
    
    .PARAMETER Credential
        Optional PSCredential for repairing the session after a restart. If omitted, the
        credential stored on the session (from New-SshSession) is used automatically.
        If neither is available, key-based authentication is attempted using the username
        from the original session. When provided explicitly, this credential also replaces
        the stored credential on the session for future repairs.
    
    .PARAMETER ShutdownGracePeriodSeconds
        How long to monitor the connection for a shutdown. If the server has not stopped
        responding within this time, the function assumes no restart occurred and returns.
        This should always be long enough for the OS to begin shutting down. Defaults to 60.
    
    .PARAMETER WaitTimeoutSeconds
        Maximum total seconds to wait for the server to come back online after it goes down.
        This includes time spent in stability checks. Defaults to 600.
    
    .PARAMETER StableForSeconds
        Minimum age, in seconds, of the current operating-system boot before the server is
        considered truly online. Temporary SSH or network failures do not reset uptime.
        Use higher values (e.g. 120-300) for scenarios with multiple reboots like DC promotion.
        Defaults to 0 (first successful connection is sufficient).
    
    .PARAMETER PollIntervalSeconds
        How often to test connectivity while waiting. Defaults to 5.

    .PARAMETER SshConnectionTimeoutSeconds
        Timeout, in seconds, for each SSH connectivity probe. Defaults to 15.
    
    .PARAMETER Port
        SSH port. When omitted, uses the port explicitly stored on the original session,
        an SSH config value, or OpenSSH's default port of 22.
    
    .EXAMPLE
        Invoke-Command -Session $session -ScriptBlock { Install-WindowsFeature AD-Domain-Services -Restart }
        Wait-SshComputer -Session $session -Credential $cred
        # $session is guaranteed working here, whether or not a restart occurred
    
    .EXAMPLE
        Invoke-SshCommand -Session $session -ScriptBlock { Install-ADDSForest -DomainName 'corp.local' -Force }
        Wait-SshComputer -Session $session -Credential $cred -ShutdownGracePeriodSeconds 120 -WaitTimeoutSeconds 900 -StableForSeconds 120
        # For DC promotion: gives 2 minutes for shutdown, waits up to 15 minutes, requires 2 minutes of stability
    
    .EXAMPLE
        Invoke-Command -Session $session -ScriptBlock { Start-Process 'setup.exe' -ArgumentList '/silent /restart' }
        Wait-SshComputer -Session $session -ShutdownGracePeriodSeconds 30 -StableForSeconds 30
        # Quick check with short grace period and stability requirement
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter()]
        [int]$ShutdownGracePeriodSeconds = 60,

        [Parameter()]
        [int]$WaitTimeoutSeconds = 600,

        [Parameter()]
        [int]$StableForSeconds = 0,

        [Parameter()]
        [int]$PollIntervalSeconds = 5,

        [Parameter()]
        [ValidateRange(1, 2147483647)]
        [int]$SshConnectionTimeoutSeconds = 15,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port
    )

    # Extract connection info from the existing session
    $info = Get-SshSessionInfo -Session $Session
    $computerName = $info.ComputerName
    $userName = $info.UserName

    # Resolve credential: explicit parameter > stored on session
    if (-not $Credential -and $info.Credential) {
        $Credential = $info.Credential
        Write-Verbose "Using stored credential from session for '$computerName'."
    }

    $hasPort = $PSBoundParameters.ContainsKey('Port')
    if (-not $hasPort -and $info.Port -gt 0) {
        $Port = $info.Port
        $hasPort = $true
    }

    Write-Verbose "Monitoring '$computerName' for potential restart (grace period: ${ShutdownGracePeriodSeconds}s)."

    # --- Phase 1: Watch for shutdown during grace period ---
    $testParams = @{
        ComputerName   = $computerName
        TimeoutSeconds = $SshConnectionTimeoutSeconds
    }

    if ($hasPort) {
        $testParams['Port'] = $Port
    }

    if ($Credential) {
        $testParams['Credential'] = $Credential
    }
    elseif ($userName) {
        $testParams['UserName'] = $userName
    }

    $graceDeadline = (Get-Date).AddSeconds($ShutdownGracePeriodSeconds)
    $serverWentDown = $false

    while ((Get-Date) -lt $graceDeadline) {
        if (-not (Test-SshConnection @testParams)) {
            $serverWentDown = $true
            Write-Verbose "Server '$computerName' is no longer responding. Restart detected."
            break
        }
        if ($Session.State -ne 'Opened') {
            $serverWentDown = $true
            Write-Verbose "Session is broken. Restart detected."
            break

        }
        Write-Verbose "Server '$computerName' still responding, monitoring for shutdown..."
        Start-Sleep -Seconds $PollIntervalSeconds
    }

    $hostReadyForRepair = $false

    if (-not $serverWentDown) {
        Write-Verbose "Server '$computerName' remained online during grace period. Validating the existing session."

        try {
            Invoke-Command -Session $Session -ScriptBlock { $null } -ErrorAction Stop
            Write-Verbose "Existing session to '$computerName' is working. No restart detected."
            return
        }
        catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
            # A fresh SSH connection works, but the supplied session has a stale transport.
            # The host is already reachable, so skip the recovery wait and repair directly.
            Write-Verbose "Existing session to '$computerName' has a stale transport. Repairing in-place."
            $hostReadyForRepair = $true
        }
    }

    # --- Phase 2: Wait for the server to come back ---
    if (-not $hostReadyForRepair) {
        Write-Verbose "Waiting for '$computerName' to come back online (timeout: ${WaitTimeoutSeconds}s)."

        $waitDeadline = (Get-Date).AddSeconds($WaitTimeoutSeconds)
        $isOnline = $false
        while ((Get-Date) -lt $waitDeadline) {
            if ($StableForSeconds -le 0) {
                if (Test-SshConnection @testParams) {
                    $isOnline = $true
                    Write-Verbose "Server '$computerName' is back online."
                    break
                }
            }
            else {
                $uptimeSeconds = Get-SshComputerUptime @testParams

                if ($null -ne $uptimeSeconds -and $uptimeSeconds -ge $StableForSeconds) {
                    $isOnline = $true
                    Write-Verbose "Server '$computerName' has been running for $uptimeSeconds seconds since its last OS restart. Stability check passed."
                    break
                }

                if ($null -ne $uptimeSeconds) {
                    $remaining = $StableForSeconds - $uptimeSeconds
                    Write-Verbose "Server '$computerName' has been running for ${uptimeSeconds}s since its last OS restart; need ${remaining}s more."
                }
            }

            Start-Sleep -Seconds $PollIntervalSeconds
        }

        if (-not $isOnline) {
            throw "Server '$computerName' did not come back online within $WaitTimeoutSeconds seconds."
        }
    }

    # --- Phase 3: Repair the session in-place ---
    Write-Verbose "Repairing session to '$computerName' in-place."

    $newSessionParams = @{
        ComputerName = $computerName
        SkipTest     = $true  # We already confirmed connectivity
    }

    if ($hasPort) {
        $newSessionParams['Port'] = $Port
    }

    if ($Credential) {
        $newSessionParams['Credential'] = $Credential
    }
    elseif ($userName) {
        $newSessionParams['UserName'] = $userName
    }

    $newSession = New-SshSession @newSessionParams
    Copy-SshSession -OldSession $Session -NewSession $newSession

    # Update stored credential if an explicit override was provided
    if ($PSBoundParameters.ContainsKey('Credential')) {
        $Session | Add-Member -NotePropertyName 'Credential' -NotePropertyValue $PSBoundParameters['Credential'] -Force
    }

    Write-Verbose "Session to '$computerName' repaired successfully."
}

function Restart-SshComputer {
    <#
    .SYNOPSIS
        Restarts a remote computer over SSH and waits for it to come back online.
    
    .DESCRIPTION
        Sends Restart-Computer -Force to the remote host via an existing PSSession, then uses
        Wait-SshComputer to wait for the server to go down, come back online, and optionally
        verify stability. The session is repaired in-place, so no reassignment is needed.
        
        The stability check is designed for scenarios like domain controller promotion where
        a server may restart multiple times. When -StableForSeconds is specified, the current
        operating-system boot must be at least that old. Temporary SSH or network failures do
        not reset the requirement; another OS restart naturally resets the reported uptime.
    
    .PARAMETER Session
        The existing PSSession to the remote computer. This session will be used to send the
        restart command and will be repaired in-place after the restart completes.
    
    .PARAMETER Credential
        Optional PSCredential for repairing the session after restart. If omitted, the
        credential stored on the session (from New-SshSession) is used automatically.
        If neither is available, key-based authentication is used with the username from
        the original session.
    
    .PARAMETER ShutdownGracePeriodSeconds
        Maximum seconds to wait for the server to go down after sending the restart command.
        This should be long enough for the OS to begin shutting down. If the server has not
        stopped responding within this time, Wait-SshComputer assumes no restart occurred
        and returns. Defaults to 120.
    
    .PARAMETER WaitTimeoutSeconds
        Maximum total seconds to wait for the server to come back online after it goes down.
        This includes time spent in stability checks. Defaults to 600.
    
    .PARAMETER StableForSeconds
        Minimum age, in seconds, of the current operating-system boot before the server is
        considered truly online. Temporary SSH or network failures do not reset uptime.
        Use higher values (e.g. 120-300) for scenarios with multiple reboots like DC promotion.
        Defaults to 0 (first successful connection is sufficient).
    
    .PARAMETER PollIntervalSeconds
        How often to test connectivity while waiting. Defaults to 5.
    
    .PARAMETER Port
        SSH port. When omitted, uses the port explicitly stored on the original session,
        an SSH config value, or OpenSSH's default port of 22.
    
    .EXAMPLE
        Restart-SshComputer -Session $session
        # Simple restart, waits for the server to come back. $session is repaired in-place.
    
    .EXAMPLE
        Restart-SshComputer -Session $session -Credential $cred
        # Restart with credential-based authentication. $session is repaired in-place.
    
    .EXAMPLE
        Restart-SshComputer -Session $session -Credential $cred -StableForSeconds 120 -WaitTimeoutSeconds 900
        # For DC promotion: waits up to 15 minutes, requires 2 minutes of continuous uptime.
    
    .EXAMPLE
        Restart-SshComputer -Session $session -StableForSeconds 60 -PollIntervalSeconds 10
        # Custom stability and polling intervals for a server that takes long to settle.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter()]
        [int]$ShutdownGracePeriodSeconds = 120,

        [Parameter()]
        [int]$WaitTimeoutSeconds = 600,

        [Parameter()]
        [int]$StableForSeconds = 0,

        [Parameter()]
        [int]$PollIntervalSeconds = 5,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port
    )

    $computerName = $Session.ComputerName

    # Resolve credential: explicit parameter > stored on session
    if (-not $Credential -and $Session.PSObject.Properties['Credential']) {
        $Credential = $Session.Credential
        Write-Verbose "Using stored credential from session for '$computerName'."
    }

    Write-Verbose "Restarting '$computerName'."

    # --- Send restart command ---
    Write-Verbose "Sending Restart-Computer -Force to '$computerName'."
    try {
        Invoke-Command -Session $Session -ScriptBlock { Restart-Computer -Force } -ErrorAction SilentlyContinue
    }
    catch {
        # Expected - the session will likely break as the server shuts down
        Write-Verbose "Restart command completed or session broke (expected): $_"
    }

    # Brief initial sleep to give the OS time to begin shutdown
    Start-Sleep -Seconds 5

    # --- Wait for restart and repair session in-place ---
    $waitParams = @{
        Session                     = $Session
        ShutdownGracePeriodSeconds  = $ShutdownGracePeriodSeconds
        WaitTimeoutSeconds          = $WaitTimeoutSeconds
        StableForSeconds            = $StableForSeconds
        PollIntervalSeconds         = $PollIntervalSeconds
        SshConnectionTimeoutSeconds = 20
    }

    if ($Credential) {
        $waitParams['Credential'] = $Credential
    }

    if ($PSBoundParameters.ContainsKey('Port')) {
        $waitParams['Port'] = $Port
    }

    Wait-SshComputer @waitParams

    Write-Verbose "Restart of '$computerName' completed. Session is ready."
}

function Enter-SshConsole {
    <#
    .SYNOPSIS
        Opens an interactive SSH console to a remote computer.
    
    .DESCRIPTION
        Launches ssh.exe directly for a fully interactive terminal session. Unlike
        Enter-PSSession, this provides a proper console that supports interactive
        programs like edit.exe, vi, top, etc.
        
        Supports the same credential and connection parameters as New-SshSession.
        When a PSCredential is provided, the SSH_ASKPASS mechanism is used for
        password authentication.
    
    .PARAMETER ComputerName
        The hostname or IP address of the remote computer.
    
    .PARAMETER Session
        An existing PSSession to extract connection details from (ComputerName,
        UserName, Port, stored Credential). The session itself is not used for
        the connection -- ssh.exe connects independently.
    
    .PARAMETER Credential
        Optional PSCredential object for password-based authentication.
    
    .PARAMETER UserName
        Optional username for key-based authentication. Ignored if Credential is provided.
    
    .PARAMETER Port
        SSH port. When omitted, uses the port explicitly stored on the supplied session,
        an SSH config value, or OpenSSH's default port of 22.
    
    .PARAMETER Shell
        The remote shell to launch. Defaults to 'pwsh' to match PSSession behavior.
        Valid values: pwsh, powershell, cmd, bash, Default.
        Use 'Default' to use the server's default login shell.
    
    .PARAMETER Options
        Additional SSH options as a hashtable, passed as -o Key=Value arguments.
    
    .EXAMPLE
        Enter-SshConsole -ComputerName server01 -Credential $cred
        # Opens an interactive SSH session with pwsh as the remote shell
    
    .EXAMPLE
        Enter-SshConsole -ComputerName server01 -Credential $cred -Shell bash
        # Opens an interactive SSH session with bash as the remote shell
    
    .EXAMPLE
        Enter-SshConsole -ComputerName server01 -Credential $cred -Shell Default
        # Opens an interactive SSH session with the server's default login shell
    
    .EXAMPLE
        Enter-SshConsole -ComputerName server01 -UserName admin
        # Opens an interactive SSH session with key-based authentication
    
    .EXAMPLE
        Enter-SshConsole -Session $session
        # Uses connection details (and stored credential) from an existing PSSession
    
    .EXAMPLE
        Enter-SshConsole -ComputerName server01 -Credential $cred -Options @{ ProxyJump = 'bastion01' }
        # Connects through a bastion host
    #>
    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ComputerName')]
        [string]$ComputerName,

        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Session')]
        [System.Management.Automation.Runspaces.PSSession]$Session,

        [Parameter()]
        [PSCredential]$Credential,

        [Parameter(ParameterSetName = 'ComputerName')]
        [string]$UserName,

        [Parameter()]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter()]
        [ValidateSet('pwsh', 'powershell', 'cmd', 'bash', 'Default')]
        [string]$Shell = 'pwsh',

        [Parameter()]
        [hashtable]$Options
    )

    $hasPort = $PSBoundParameters.ContainsKey('Port')

    # If Session is provided, extract connection info
    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        $info = Get-SshSessionInfo -Session $Session
        $ComputerName = $info.ComputerName

        if (-not $hasPort -and $info.Port -gt 0) {
            $Port = $info.Port
            $hasPort = $true
        }

        if (-not $Credential -and $info.Credential) {
            $Credential = $info.Credential
            Write-Verbose "Using stored credential from session for '$ComputerName'."
        }

        if (-not $Credential -and -not $UserName -and $info.UserName) {
            $UserName = $info.UserName
        }
    }

    # Build SSH arguments
    $sshArgs = @('-o', 'StrictHostKeyChecking=no')

    if ($Shell -ne 'Default') {
        $sshArgs += '-t'
    }

    if ($hasPort) {
        $sshArgs += @('-p', $Port)
    }

    if ($Credential) {
        $sshArgs += '-o', 'PreferredAuthentications=password'
        $sshArgs += '-o', 'PubkeyAuthentication=no'
    }

    # Add user-provided options
    if ($Options) {
        foreach ($key in $Options.Keys) {
            $sshArgs += '-o', "$key=$($Options[$key])"
        }
    }

    # Build target
    $effectiveUserName = if ($Credential) { $Credential.UserName } elseif ($UserName) { $UserName } else { $null }
    $sshTarget = if ($effectiveUserName) { "$effectiveUserName@$ComputerName" } else { $ComputerName }
    $sshArgs += @('--', $sshTarget)

    # When a specific shell is requested, force TTY allocation and append the shell command
    if ($Shell -ne 'Default') {
        if ($Shell -eq 'pwsh' -or $Shell -eq 'powershell') {
            # Set a prompt function that mimics Enter-PSSession's [hostname]: PS path> format
            # Use -EncodedCommand to avoid escaping issues across shell layers
            $promptScript = 'if ($PSVersionTable.PSVersion.Major -eq 5) { Write-Host "Windows PowerShell $($PSVersionTable.PSVersion.ToString())`n" } else { Write-Host "PowerShell $($PSVersionTable.PSVersion.ToString())`n" }; function prompt { "[" + $env:COMPUTERNAME.ToLower() + "]: PS " + $executionContext.SessionState.Path.CurrentLocation + (">" * ($nestedPromptLevel + 1)) + " " }'
            $encodedCommand = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($promptScript))
            $sshArgs += $Shell, '-NoExit', '-e', $encodedCommand
        }
        else {
            $sshArgs += $Shell
        }
    }

    Write-Verbose "Launching: ssh $($sshArgs -join ' ')"

    try {
        if ($Credential) {
            Set-SshAskpassEnvironment -Credential $Credential
        }

        & ssh @sshArgs
    }
    finally {
        if ($Credential) {
            Remove-SshAskpassEnvironment
        }
    }
}

#endregion Public Functions

Export-ModuleMember -Function Test-SshConnection, New-SshSession, Invoke-SshCommand, Send-SshFile, Receive-SshFile, Wait-SshComputer, Restart-SshComputer, Enter-SshConsole
