//! Auto-fix PowerShell scripts, one per check id.
//!
//! Each script runs elevated, is idempotent (safe to apply twice), and emits
//! one "OK: <action>" / "FAIL: <action> - <reason>" line per action followed
//! by a final "DONE" line so the Rust side can parse per-action results.
//!
//! Checks with no entry here are intentionally not auto-fixable
//! (secureboot, browsers, bookmarks, suspicious_files,
//! hidden_persistence, listening_ports, gmail, wifi).

use std::collections::HashMap;

pub fn fix_scripts() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::new();

    m.insert(
        "bitlocker",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
    Write-Output 'FAIL: BitLocker is not available on this Windows edition (Home does not include BitLocker management). Options: upgrade to Pro/Enterprise, or enable Device Encryption if the device supports it (Settings > Privacy & Security > Device encryption).'
    Write-Output 'DONE'
    exit 0
}
$vol = @(Get-BitLockerVolume | Where-Object { ($_.VolumeType -eq 'OperatingSystem' -or $_.VolumeType -eq 'FixedData') -and $_.ProtectionStatus -ne 'On' -and $_.ProtectionStatus -ne 'OnWithAutoUnlock' -and $_.EncryptionPercentage -eq 0 })
if ($vol.Count -eq 0) {
    Write-Output 'OK: all fixed drives already protected or currently encrypting'
    Write-Output 'DONE'
    exit 0
}
$recDir = Join-Path ([Environment]::GetFolderPath('Desktop')) ('BitLocker-Recovery-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $recDir -Force | Out-Null
foreach ($v in $vol) {
    Do-Fix "enable BitLocker on $($v.MountPoint)" {
        Enable-BitLocker -MountPoint $v.MountPoint -TpmProtector -RecoveryKeyProtector -RecoveryKeyPath $recDir -ErrorAction Stop | Out-Null
    }
}
Write-Output "OK: recovery keys (.bek) saved in $recDir - back them up now (USB/cloud), they are needed if the TPM ever fails"
Write-Output 'DONE'
"#,
    );

    m.insert(
        "windows_updates",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
Do-Fix 'install critical/important updates' {
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $r = $s.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $upd = @($r.Updates | Where-Object { $_.MsrcSeverity -eq 'Critical' -or $_.MsrcSeverity -eq 'Important' })
    if ($upd.Count -eq 0) { throw 'no critical/important updates pending' }
    $d = New-Object -ComObject Microsoft.Update.Downloader
    $i = New-Object -ComObject Microsoft.Update.Installer
    foreach ($u in $upd) { $d.Updates.Add($u) }
    $d.Download()
    foreach ($u in $d.Updates) { $i.Updates.Add($u) }
    $i.AcceptEULA()
    $res = $i.Install()
    if ($res.ResultCode -ne 2 -and $res.ResultCode -ne 5) { throw "installer result code $($res.ResultCode)" }
}
Write-Output 'DONE'
"#,
    );

    m.insert(
        "defender",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
Do-Fix 'real-time protection on' { Set-MpPreference -DisableRealtimeMonitoring $false }
Do-Fix 'cloud-delivered protection on' { Set-MpPreference -DisableBlockAtFirstSeen $false }
Do-Fix 'behavior monitoring on' { Set-MpPreference -DisableBehaviorMonitoring $false }
Do-Fix 'network intrusion prevention on' { Set-MpPreference -DisableIntrusionPreventionSystem $false }
Do-Fix 'IOAV (download) scanning on' { Set-MpPreference -DisableIOAVProtection $false }
Do-Fix 'script scanning on' { Set-MpPreference -DisableScriptScanning $false }
Do-Fix 'email scanning on' { Set-MpPreference -DisableEmailScanning $false }
Do-Fix 'archive scanning on' { Set-MpPreference -DisableArchiveScanning $false }
Do-Fix 'removable drive scanning on' { Set-MpPreference -DisableRemovableDriveScanning $false }
Do-Fix 'Defender services startable' { Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "firewall",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
Do-Fix 'enable all firewall profiles' { Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True }
Do-Fix 'default inbound action = Block' { Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block }
Do-Fix 'default outbound action = Allow' { Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "uac",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Do-Fix 'EnableLUA=1 (UAC on)' { Set-Dword $k 'EnableLUA' 1 }
Do-Fix 'ConsentPromptBehaviorAdmin=5' { Set-Dword $k 'ConsentPromptBehaviorAdmin' 5 }
Do-Fix 'PromptOnSecureDesktop=1' { Set-Dword $k 'PromptOnSecureDesktop' 1 }
Do-Fix 'FilterAdministratorToken=1' { Set-Dword $k 'FilterAdministratorToken' 1 }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "smbv1",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
Do-Fix 'remove SMBv1 optional feature' { Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null }
Do-Fix 'SMBv1 server protocol off' { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force }
Do-Fix 'SMBv2 server protocol on' { Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "services",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
$svcs = @('RemoteRegistry','SSDPSRV','upnphost','DiagTrack','dmwappushservice','RetailDemo','XblGameSave','XblAuthManager','XboxNetApiSvc')
foreach ($svc in $svcs) {
    Do-Fix "disable $svc" {
        $s = Get-Service -Name $svc -ErrorAction Stop
        if ($s.Status -eq 'Running') { Stop-Service -Name $svc -Force }
        Set-Service -Name $svc -StartupType Disabled
    }
}
Write-Output 'DONE'
"#,
    );

    m.insert(
        "audit",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
$subs = @('Logon','Logoff','Account Lockout','Security System Extension','System Integrity','IPsec Driver','Other System Events','Audit Policy Change','Authentication Policy Change','Authorization Policy Change','MPSSVC Rule-Level Policy Change','Filtering Platform Policy Change','Other Policy Change Events','Sensitive Privilege Use','Non Sensitive Privilege Use','Process Creation','Process Termination','DPAPI Activity','RPC Events','IPsec Main Mode','IPsec Quick Mode','IPsec Extended Mode')
foreach ($sub in $subs) {
    Do-Fix "audit $sub" { auditpol /set /subcategory:"$sub" /success:enable /failure:enable }
}
Write-Output 'DONE'
"#,
    );

    m.insert(
        "passwords",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
Do-Fix 'password + lockout policy hardened' {
    net accounts /minpwlen:14 /maxpwage:90 /uniquepw:24 /minpwage:1 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net accounts exited with $LASTEXITCODE" }
}
Write-Output 'DONE'
"#,
    );

    m.insert(
        "registry",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
Do-Fix 'AutoRun off (NoDriveTypeAutoRun=255)' { Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 }
Do-Fix 'LLMNR disabled' { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 }
Do-Fix 'WPAD disabled' { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' 'DisableWpad' 1 }
Do-Fix 'SMB client signing required' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature' 1 }
Do-Fix 'SMB server signing required' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature' 1 }
Do-Fix 'null sessions restricted' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous' 1 }
Do-Fix 'anonymous SAM restricted' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymousSAM' 1 }
Do-Fix 'WDigest caching disabled' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 }
Do-Fix 'PowerShell ScriptBlock logging' { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1 }
Do-Fix 'PowerShell transcription' { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'EnableTranscriptioning' 1 }
Do-Fix 'LSASS protection (RunAsPPL)' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' 1 }
Do-Fix 'SafeDllSearchMode on' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1 }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "rdp",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Do-Fix 'require NLA (UserAuthentication=1)' { Set-Dword $k 'UserAuthentication' 1 }
Do-Fix 'require high encryption (MinEncryptionLevel=3)' { Set-Dword $k 'MinEncryptionLevel' 3 }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "smb_hardening",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
Do-Fix 'SMB server signing enabled' { Set-SmbServerConfiguration -EnableSecuritySignature $true -Force }
Do-Fix 'SMB server signing required' { Set-SmbServerConfiguration -RequireSecuritySignature $true -Force }
Do-Fix 'insecure guest auth disabled' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'EnableGuestAuth' 0 }
Do-Fix 'Guest account disabled' { net user guest /active:no | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user exited with $LASTEXITCODE" } }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "account_hardening",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
$w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Do-Fix 'auto-logon disabled' { Set-Dword $w 'AutoAdminLogon' 0 }
Do-Fix 'stored DefaultPassword removed' { Remove-ItemProperty -Path $w -Name 'DefaultPassword' -ErrorAction SilentlyContinue }
Do-Fix 'LSA protection (RunAsPPL=1)' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' 1 }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "smartscreen",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
Do-Fix 'SmartScreen policy enabled' { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1 }
Do-Fix 'ShellSmartScreenLevel=Block' { New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'ShellSmartScreenLevel' -Value 'Block' -PropertyType String -Force | Out-Null }
Do-Fix 'ScriptBlock logging enabled' { Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\ScriptBlockLogging' 'EnableScriptBlockLogging' 1 }
Do-Fix 'WinRM stopped and disabled' { $s = Get-Service -Name WinRM -ErrorAction Stop; if ($s.Status -eq 'Running') { Stop-Service -Name WinRM -Force }; Set-Service -Name WinRM -StartupType Disabled }
Write-Output 'DONE'
"#,
    );

    m.insert(
        "autorun",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
$paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer','HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer')
foreach ($p in $paths) {
    Do-Fix "NoDriveTypeAutoRun=255 ($p)" { Set-Dword $p 'NoDriveTypeAutoRun' 255 }
    Do-Fix "DisableAutoplay=1 ($p)" { Set-Dword $p 'DisableAutoplay' 1 }
}
Write-Output 'DONE'
"#,
    );

    m.insert(
        "ntlm",
        r#"
$ErrorActionPreference='Stop'
function Do-Fix($name,$blk){ try { & $blk | Out-Null; Write-Output "OK: $name" } catch { Write-Output "FAIL: $name - $($_.Exception.Message)" } }
function Set-Dword($path,$name,$value){ if(-not (Test-Path $path)){ New-Item -Path $path -Force | Out-Null }; New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null }
Do-Fix 'LmCompatibilityLevel=5 (NTLMv2 only)' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel' 5 }
Do-Fix 'WDigest plaintext caching off' { Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 }
Write-Output 'DONE'
"#,
    );

    m
}