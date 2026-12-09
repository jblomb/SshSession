@{
    RootModule        = 'SshSession.psm1'
    ModuleVersion     = '2.0.1'
    GUID              = 'a3f7e8d2-5b4c-4a1f-9e6d-8c2b3a4f5e6d'
    Author            = 'Jan Blomberg'
    CompanyName       = ''
    Copyright         = '(c) 2025. All rights reserved.'
    Description       = 'Enables PSCredential-based authentication for SSH remoting in PowerShell 7. Wraps New-PSSession, Invoke-Command, and Copy-Item with SSH_ASKPASS support. Includes connectivity testing with timeout protection, interactive SSH console for full terminal support, and credentials stored on session objects for automatic repair.'
    PowerShellVersion = '7.0'
    
    FunctionsToExport = @(
        'Test-SshConnection'
        'New-SshSession'
        'Invoke-SshCommand'
        'Send-SshFile'
        'Receive-SshFile'
        'Wait-SshComputer'
        'Restart-SshComputer'
        'Enter-SshConsole'
    )
    
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    
    PrivateData       = @{
        PSData = @{
            Tags         = @('SSH', 'Remoting', 'PSSession', 'Credential', 'Authentication')
            LicenseUri   = ''
            ProjectUri   = ''
            ReleaseNotes = @'
2.0.1
- Fixed Windows askpass handling of passwords containing command-shell metacharacters.
- Fixed Enter-SshConsole TTY allocation when launching a specific remote shell.

2.0.0
- Breaking: StableForSeconds now requires the current OS boot to be at least the requested age instead of requiring uninterrupted successful SSH probes
- Temporary SSH and network failures no longer reset stability; an actual OS restart naturally resets the remote uptime
- Added a shared native SSH probe and remote uptime detection using Environment.TickCount64
- SSH commands now use structured argument arrays, and omitted ports honor SSH configuration before falling back to OpenSSH's default
- Fixed Wait-SshComputer session recovery by validating apparently healthy sessions, using the PSSession State property, and honoring the configured probe timeout

1.9.3
- Improved: Test-SshConnection now uses Write-Warning instead of Write-Verbose for failure messages, making connection problems visible without -Verbose
- Added Format-SshError helper inside Test-SshConnection for indented, readable error output
- Fixed: SSH stderr (host key warnings, auth failures, etc.) is now captured and included in warning output via 2>&1
- Changed result check from -eq to -contains to handle mixed stdout/stderr output arrays
- Removed separate job failure state check in favor of unified result handling

1.9.2
- Fixed: Repair-SshSession no longer returns $true to the output stream, which was leaking into command results during transport retry

1.9.1
- Fixed: New-SshSession now clones the user-provided -Options hashtable before merging credential auth options
- Previously, passing a shared hashtable to multiple calls would have PreferredAuthentications and PubkeyAuthentication permanently added to the caller's variable
- Fixed: Repair-SshSession no longer returns $true to the output stream, which was leaking into command results during transport retry repairs

1.9.0
- Invoke-SshCommand, Send-SshFile, and Receive-SshFile now automatically retry on transport failures
- Sessions that report 'Opened' but have a dead transport (e.g. after an unexpected server restart) are repaired and retried once
- Only PSRemotingTransportException triggers a retry; non-transport errors (real command/script failures) propagate immediately
- Added private Repair-SshSession helper to consolidate in-place session repair logic across all functions
- Existing pre-repair for visibly broken sessions (State -ne 'Opened') is preserved as an optimistic fast path

1.8.0
- Added Enter-SshConsole for interactive SSH console sessions using ssh.exe directly
- Provides a proper terminal that supports interactive programs (edit.exe, vi, top, etc.)
- Defaults to pwsh as remote shell to match PSSession behavior
- Shows [hostname]: PS path> prompt for pwsh/powershell shells, matching Enter-PSSession
- Supports -Shell parameter to select remote shell: pwsh, powershell, cmd, bash, or Default
- Accepts the same connection parameters as New-SshSession (ComputerName, Credential, UserName, Port, Options)
- Supports -Session parameter to extract connection details from an existing PSSession
- Uses SSH_ASKPASS for credential-based authentication, consistent with the rest of the module

1.7.0
- Credential is now stored on the PSSession object as a NoteProperty when created with New-SshSession -Credential
- All functions that accept -Session automatically use the stored credential for repair when no explicit -Credential is provided
- Explicit -Credential always takes priority over the stored credential (supports credential changes after reboot)
- Explicit -Credential updates the stored credential on the session for future repairs
- Copy-SshSession preserves the stored credential when transplanting session internals
- Wait-SshComputer and Restart-SshComputer no longer require -Credential if the session was created with one

1.6.0
- Added Wait-SshComputer for waiting on potential restarts and repairing sessions in-place
- Monitors a shutdown grace period to detect if the server goes down, then waits for online with optional stability check
- Session is repaired in-place via reflection when a restart is detected, no reassignment needed
- Refactored Restart-SshComputer to use Wait-SshComputer internally, now repairs in-place (no return value)
- Restart-SshComputer now uses ShutdownGracePeriodSeconds instead of RestartTimeoutSeconds (breaking change)

1.5.0
- In-place session repair for Invoke-SshCommand, Send-SshFile, and Receive-SshFile
- When a broken session is repaired, the caller's variable is updated in-place via reflection
- No longer requires reassigning the session variable after repair in these functions
- Added private Copy-SshSession helper for reflection-based session transplant
- New-SshSession -Session and Restart-SshComputer still return new session objects (unchanged)

1.4.0
- Added -Session parameter to New-SshSession for repairing broken/disconnected sessions
- Added -Session with -Credential support to Invoke-SshCommand, Send-SshFile, and Receive-SshFile
- Restart-SshComputer now uses New-SshSession -Session internally for session replacement
- Added private Get-SshSessionInfo helper for extracting connection details from existing sessions

1.3.0
- Added Restart-SshComputer for restarting remote servers and returning a new session
- Supports stability checks for multi-reboot scenarios (e.g. DC promotion)
- Configurable timeouts for shutdown detection, wait-for-online, and stability duration

1.2.0
- Fixed credential auth falling back to key-based auth
- New-SshSession now forces password-only auth when credentials are provided
- Test-SshConnection also forces password-only auth with credentials

1.1.0
- Added Test-SshConnection for connectivity testing with timeout protection
- New-SshSession now tests connectivity by default (use -SkipTest to bypass)
- Added -TestTimeoutSeconds parameter to New-SshSession
- Refactored SSH_ASKPASS handling into private helper functions

1.0.0
- Initial release. Provides credential-based SSH session management for PowerShell 7.
'@
        }
    }
}
