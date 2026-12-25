# Network sign-ins from Windows NPS

On each Windows server that already logs network sign-ins, use Windows PowerShell 5.1. The sender reads Security events 6272 and refused computer names from 6273. It never changes auditing, the log size or NPS. The Security log is the only buffer. If older entries disappear during an outage, Settings shows the gap.

1. Under **Settings → Network sign-ins**, choose **Add a server**, enter a **Server name**, and choose **Create the key**. Copy **The key** and **Where to send sign-ins** (then choose **I've copied the key**). Each server needs its own key. Choose **Revoke key** (**Revoke the key**) to stop new reports immediately and keep existing records. Choose **Delete** (**Delete the server**) to permanently remove the server and its records from the live database. Backups can still contain account names, devices and sign-in times. Protect them accordingly.
2. Use a dedicated account in **Event Log Readers**. Keep the script in a directory only administrators can change. Use a directory below the drive root. Give the account a separate empty local state directory for its two bookmark files and an exclusive lock file, with permission to create, replace and delete them. Keep that directory separate from the script. Use a trusted server certificate.
3. Test the XML conversion offline with `tools\nps\Test-NetworkSignIns.ps1`. For a manual run, start Windows PowerShell as the reader account. The following prompts for the key without saving it.

```powershell
.\Send-NetworkSignIns.ps1 -Endpoint https://inventory.example.net/api/v1/network-signins -StateDirectory C:\Panoptes\State
```

4. For unattended use, follow the [Task Scheduler setup](#send-every-minute-with-windows-task-scheduler). The sender locks its state directory and ends within 45 seconds. It follows no HTTP redirects.
5. Check when Panoptes last heard from the server, even on a quiet day. A missing report can mean the account cannot read the log, the bookmark cannot be replaced, the key was revoked or the HTTPS connection failed. Fix the cause and let the next run retry. Never disable certificate verification.

The first run sends a heartbeat and saves the newest Security event as its starting point. It imports no older records. Each later run sends a heartbeat first and reads up to the newest record captured before the scan. Even a page with no sign-ins moves the Windows bookmark forward. The reader runs in the worker process. It filters on 6272 and 6273 and checkpoints at 4,096 matching events or 100 relevant records, whichever comes first. If the bookmark is unreadable, the sender reports a gap and starts again at the newest record. After a clear or overwrite it resumes at the oldest available record. Only a complete answer for every post on that page replaces the previous bookmark. A failed post can repeat records and increase the received count. It cannot count a sign-in twice. Each request takes at most ten seconds and carries at most 100 records or 64 KiB. A busy response leaves the bookmark in place.

## Send every minute with Windows Task Scheduler

Use this only on **member servers** after a successful manual trial and authorization to schedule it. Do not use this procedure on domain controllers: ordinary accounts lack **Allow log on locally** there (which `runas` also requires), adding logon or batch rights through Default Domain Controllers Policy applies to every domain controller, **Event Log Readers** on a domain controller is a domain group covering all domain controllers' logs, and defining either right in a GPO replaces the existing list.

The installer creates one task named **Panoptes Network Sign-ins** in the Task Scheduler root and one folder under the reader's local profile. It leaves Windows accounts, group memberships, auditing, log size, NPS, trust stores and execution policy alone. It never starts the sender directly. Group Managed Service Accounts (gMSAs) are not supported because the installer requires an interactive console and typed password. Each scheduled run starts two PowerShell processes, which adds logon events (if audited) to the Security log and entries to the PowerShell log.

### Prepare the account and server

1. Use a dedicated ordinary Windows account with **Event Log Readers**, **Log on as a batch job**, a local profile, permission to register its own task and access to the HTTPS endpoint. Confirm **Log on as a batch job** is granted before registering (a missing batch right can still return success when registering, leaving a task that never starts). Check that policy permits a password-backed task. If the account lacks these rights, stop and ask the Windows administrator. Do not elevate the installer or run it under a different identity.
2. Use the HTTPS name on the certificate. The Windows trust store used by the reader must already trust its chain. For a private CA, have the administrator manage its public root using the site's usual Windows policy. The scheduled action uses Windows trust only.
3. Put these files together on a local disk in `C:\Program Files\Panoptes-NPS` (or another directory writable only by administrators and SYSTEM, not a new folder directly under `C:\`, where ordinary users can normally add files). Give the reader read and execute access. After reviewing downloaded files, run `Unblock-File` on them if `RemoteSigned` is in effect.

   - `Send-NetworkSignIns.ps1`
   - `Run-NetworkSignInsTask.ps1`
   - `Install-NetworkSignInsTask.ps1`

4. Open Windows PowerShell 5.1 as the reader with its profile loaded. Change to the script folder. Run the preview with the HTTPS address shown under **Where to send sign-ins** in **Settings → Network sign-ins**. It checks for existing files and tasks without prompting for secrets or making changes.

```powershell
$endpoint = Read-Host 'Where to send sign-ins (HTTPS address from Panoptes)'
.\Install-NetworkSignInsTask.ps1 -Endpoint $endpoint -WhatIf
```

### Register and verify

Under **Settings → Network sign-ins**, choose **Add a server** and **Create the key** for this installation. Never reuse the manual trial key. In the same console run the following command.

```powershell
.\Install-NetworkSignInsTask.ps1 -Endpoint $endpoint
```

Enter the new NPS key at the first secure prompt and the current reader account's Windows password at the second. Task Scheduler receives the password to run when the reader is signed out. The script stores only the NPS key in `key.dpapi`, encrypted using Windows DPAPI for that account on this computer. Only the reader, SYSTEM and administrators have access to the folder. Neither secret appears in task arguments.

Before changing the reader's password, disable the task first so minute-by-minute retries with the old password do not lock the account; then update the saved password in Task Scheduler and re-enable the task. If an administrator resets a *local* reader account's password, its DPAPI key can become unreadable; remove the task and key, and reinstall with a new Panoptes key.

A pre-existing task or folder stops installation. Review it before taking any action. A registration failure cleans up newly created files. Revoke the unused Panoptes key if you abandon setup.

The first scheduled run is a minute after registration. It sends a heartbeat and records the newest Security event. Later runs read new events. A run cannot overlap another. After two minutes check **Last heard** and **Record counts**, and inspect the task locally.

```powershell
Get-ScheduledTaskInfo -TaskPath '\' -TaskName 'Panoptes Network Sign-ins' |
    Select-Object LastRunTime, LastTaskResult, NextRunTime
```

A successful invocation returns `0`. `LastTaskResult` `267011` (`0x41303`) means the task has never run (often caused by a missing **Log on as a batch job** right). A quiet log can produce a heartbeat without sign-ins. A failed run leaves only exit code `1`; to see the error message, run `.\Run-NetworkSignInsTask.ps1 -Endpoint $endpoint` in the reader's console. Also check the reader's rights, saved task password and Windows trust. A new profile or another host may be unable to decrypt the key.

### Remove the task and key

First choose **Revoke key** (**Revoke the key**) for this server in **Settings → Network sign-ins**. In the reader's console verify that the task points to the reviewed runner on this computer. Disable it, wait for any current run to finish and then remove it. Only the named files in this reader's folder are removed. Unexpected files prevent removal of the directory.

```powershell
$name = 'Panoptes Network Sign-ins'
(Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop).Actions | Select-Object Execute, Arguments
```

After verifying the action, run the following as the same reader. It is safe to rerun if the task was already unregistered.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $name = 'Panoptes Network Sign-ins'
    $task = $null
    try {
        $task = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
    }
    if ($null -ne $task) {
        Disable-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop | Out-Null
        Start-Sleep -Seconds 65
        if ((Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop).State -eq 'Running') {
            throw 'Wait for the task to finish.'
        }
        Unregister-ScheduledTask -TaskPath '\' -TaskName $name -Confirm -ErrorAction Stop
    }
    $stillThere = $true
    try {
        $null = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $stillThere = $false } else { throw }
    }
    if ($stillThere) { throw 'Task still registered.' }
    $state = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Panoptes-NPS'
    if (Test-Path -LiteralPath $state) {
        foreach ($file in 'key.dpapi', 'Security.xml', 'Security.next.xml', 'sender.lock') {
            $path = Join-Path $state $file
            if (Test-Path -LiteralPath $path) { [IO.File]::Delete($path) }
        }
        [IO.Directory]::Delete($state, $false)
    }
}
```

If the reader cannot sign in, or an interrupted setup left only the folder behind, an administrator can remove both manually: choose **Revoke key** (**Revoke the key**) in **Settings → Network sign-ins**, open Task Scheduler (`taskschd.msc`), disable **Panoptes Network Sign-ins** in **Task Scheduler Library** (`\`), wait at least 65 seconds for any running instance to stop, delete the task, and then inspect and remove `C:\Users\<reader>\AppData\Local\Panoptes-NPS` (confirming only `key.dpapi`, `Security.xml`, `Security.next.xml` and `sender.lock` are inside).

Revocation preserves historical reports. Choose **Delete** (**Delete the server**) separately in **Settings → Network sign-ins** to remove its live sign-in history. The administrator can remove the three script files from `C:\Program Files\Panoptes-NPS` if nothing else uses them.

## Trusting a private authority

For scheduled use prefer Windows trust. The optional certificate handler compiles on every run. It checks the pinned authority, the host name and the chain without online revocation checks. Obtain the public root certificate and its SHA-256 fingerprint independently from the administrator. Verify the fingerprint against the DER certificate. On .NET Framework 4.7.1 or newer with per-handler certificate validation, put `Authority.cs` next to the sender and pass `-Authority C:\Panoptes\root.cer -Fingerprint $sha256` with the 64 hexadecimal digits. Only this client trusts that authority. Windows still checks the server name. The check fails closed if the feature is unavailable or the chain cannot be verified.

For older runtimes or a managed trust store, an administrator can deploy the verified root through Group Policy, or open `certlm.msc`, select **Trusted Root Certification Authorities → Certificates → All Tasks → Import** and import only the verified public root. This trusts the authority for the machine. Omit both optional parameters when using Windows trust.

## What the server sends

Each JSON post contains the time of the oldest Security event, an optional gap with start and end times, and a list of records. A record carries the event ID, time, record number, client MAC, port type, NAS identifier and address, authentication method and provider. A successful sign-in also carries the resolved account, SID, policy and two flags indicating a trailing dollar sign or a host/ prefix in the supplied name. A resolved domain account or UPN takes precedence. For a canonical directory path a supplied trailing dollar sign identifies a computer, a host/ prefix gives only an unverified name, and other names are shown by the last path component. A refused computer contributes only its supplied host name as identity. That name is unverified. Panoptes takes Ethernet and Wi-Fi only.

Panoptes accepts up to 5,000 new records per key in a rolling minute. Replays do not spend the record budget. An empty or hint-only post costs at least one. Refused computer names have a separate allowance of 5,000 per minute. Excess hints are skipped so that successful sign-ins can continue. After ten minutes without a report, Settings marks the server silent and device pages warn that newer sign-ins may be missing. It refuses records over seven days old or over ten minutes ahead, with one exception. When an event is 50 to 70 minutes ahead, Panoptes uses its arrival time and warns about the server clock. Deduplication still uses the original timestamp. A valid response gives counts for accepted and refused records without disclosing inventory matches. Unrecognized addresses wait up to a day, with space for 20,000 pending records per server. At most 2,000 new people per server can be recorded in a UTC day. A server can add up to 50,000 new daily rows each UTC day, including at most 5,000 rows of refused computer names. Only the latest such name per MAC address, server and UTC day is kept. Up to 1,000 pending records can be hints. Up to four named policies are kept per identity, MAC address, server and UTC day. Additional policies and names longer than 100 characters share the reserved “(other)” group. Settings shows the last time a storage limit was reached and up to 100 log gaps per server. The doctor reports skipped records for 24 hours. Visitors and ambiguous addresses are excluded. Daily totals use UTC days. Those of people stay with the device, up to the last 150 days with a sign-in for each account, because [whose a device is](whose-devices.md) is worked out from them. Those of computers and refused names stay for 90 days. Sign-ins do not create, merge or mark devices as seen.

## Offline delivery checks

From the repository root, run the following in a disposable container. The delivery test makes a temporary copy with synthetic Windows events and an HTTP listener on loopback. It uses the sender’s HTTP client, lock file, process limit and bookmark replacement. This does not test Windows event filtering, certificate trust or the Windows PowerShell runtime.

```sh
docker run --rm --network none --memory 750m --cpus 2 \
  -v "$PWD/tools/nps:/nps:ro" -e POWERSHELL_TELEMETRY_OPTOUT=1 \
  mcr.microsoft.com/powershell@sha256:62300a213a9293916333df2b014cd3a8f22fb0b0b65f2bb446aaf436bcf8c868 \
  pwsh -NoProfile -NonInteractive -Command '& /nps/Test-TaskFiles.ps1; . /nps/Test-NetworkSignIns.ps1; & /nps/Test-Authority.ps1; & /nps/Test-Delivery.ps1'
```
