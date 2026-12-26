# Network sign-ins from Windows NPS

On each Windows Network Policy Server, Panoptes reads successful network sign-ins (Security event 6272) and refused computer names (6273). It leaves NPS, auditing, groups, services, certificate trust and Windows policies alone.

## Install or update

Windows must trust the HTTPS certificate on the local computer. If Panoptes uses its own authority, verify and install its public root first (`deploy/compose/secrets/ca/ca.crt`). See [Trusting a private authority](#trusting-a-private-authority). Any proxy must work for SYSTEM too.

1. In **Settings → Network sign-ins**, choose **Add a server**, enter a name and choose **Create the key**. Use a different key for each server.
2. Download the scripts there on the NPS server. The file has the scripts of your version and the address of your Panoptes, but no key.
3. Open 64-bit Windows PowerShell 5.1 as an administrator in the folder with the download, and run the command that the page shows. It has your version in place of `dev`.
4. Paste the key with a right-click. PowerShell hides it.

```powershell
Unblock-File .\panoptes-signins-dev.zip; Expand-Archive .\panoptes-signins-dev.zip . -Force; .\panoptes-signins\Install-PanoptesSignIns.ps1
```

SYSTEM will run these scripts. So the installer stops if anybody else but administrators and you can change the folder, for example on a network drive or in a new folder directly under `C:\`. Unpack them under `C:\Program Files` then. If the address is wrong, set `PANOPTES_PUBLIC_URL` on the host and download again. From the Panoptes source, copy the folders `tools\nps` and `tools\shared` instead. The installer then asks for the address, too.

The installer waits for Panoptes to accept a test report from **Panoptes Network Sign-ins**, a task that runs every minute as **SYSTEM**. It needs existing read access to Security. It leaves an already disabled task disabled after the test. If NPS auditing is off, the installer warns you. A test report can succeed even when Windows records no sign-ins.

The first report starts at the newest event. The installer never counts old events. To update the scripts, choose **Update the scripts** in Settings, do the same and press Enter when it asks for the key. That keeps the one that's installed. To replace it, paste a new one. An update keeps the bookmark for the same address. If you change the address, the new destination starts at the newest event. If the test report fails, the installer rolls back the change. When changing the registration or organization at the same address, revoke the old key, remove the sender and reinstall it so pending events cannot go to the new registration.

The scripts and encrypted key are under `Program Files\Panoptes-NPS\current`. Windows DPAPI protects the key for this machine. Anyone on this machine who can read the encrypted file could decrypt it. Only SYSTEM and administrators have access to the installed scripts, key and separate `state` folder. Protect backups too.

### Moving from another sender

The installer never removes another sender. It stops if a task of the same name or the folder is already there, and it doesn't notice a task of another name. So remove the old one yourself first.

1. Unpack the new scripts in another folder than the old ones. Have the key ready. Start the installer and wait at the prompt for the key.
2. In a second console, wait until the old task has finished a report. Then remove it the way it was set up. For a task with its own reader account, see [below](#remove-a-task-with-its-own-account).
3. If the old scripts are in `C:\Program Files\Panoptes-NPS`, empty that folder first and delete it. The new installation uses the same one.
4. Finish the prompt for the key right away. Check the first report in Settings and revoke the old key if you replaced it.

Sign-ins between the old sender's last report and the new sender's first one are skipped, so don't pause between these steps. The removal below takes a little over a minute. If the new installation fails, the old sender doesn't come back by itself. Mend the cause and run the installer again.

### Remove a task with its own account

`Install-NetworkSignInsTask.ps1` made a task that runs as an ordinary reader account. In that account's console, check that the task points to your script. Then run the following. It is safe to run again if the task is already gone, and it removes only its own files.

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

If that account cannot sign in, an administrator can do the same by hand. Disable **Panoptes Network Sign-ins** in Task Scheduler, wait 65 seconds, delete it and then delete `C:\Users\<reader>\AppData\Local\Panoptes-NPS`.

## Check or remove

In the same administrator console, check when Panoptes last accepted a report, how the last run ended and the last error, if any.

```powershell
.\Get-PanoptesSignIns.ps1
```

**Working** means installation finished, the task is enabled, the last run succeeded or is still running, and Panoptes answered within three minutes. Check **Last heard** and **Record counts** in Settings too. The Security log is the only buffer. If Windows overwrites events during an outage, Settings shows a gap.

If an installation stops during its test, for example because the server restarts, the sender sends no sign-ins until you run the installer again. The only exception is a test that Panoptes had already confirmed, unless the task was disabled before. Running the installer again clears what an interrupted update left, keeps the bookmark and leaves a disabled task disabled. Only if one of its two main folders is missing does it ask you to run the removal command below first. That discards the bookmark, so sign-ins that weren't sent yet are skipped, and the new task is enabled. Revoke abandoned keys.

To stop reporting, choose **Revoke key** in Settings. Then remove the local task, scripts, key and bookmarks.

```powershell
.\Remove-PanoptesSignIns.ps1
```

Revocation keeps existing records. **Delete the server** removes its records from the live database. Backups can still contain account names, devices and sign-in times.

## Delivery

Each run starts two PowerShell processes. Windows may log their starts and scripts. At 60 KB a minute a 15 MB PowerShell log holds about four hours. Check retention on this server.

The sender locks its state directory for up to 45 seconds and follows no HTTP redirects. Each run sends a heartbeat first and reads up to the newest record captured before the scan. Even a page with no sign-ins moves the bookmark forward. The reader filters on 6272 and 6273 and checkpoints at 4,096 matching events or 100 relevant records, whichever comes first. If the bookmark is unreadable, the sender reports a gap and starts again at the newest record. If the bookmark's record is now another event, for example in a restored log, it reports a gap and reads the log from its oldest record. After a clear or overwrite it resumes at the oldest available record. Only a complete answer for every post on that page replaces the previous bookmark. A failed post can repeat records and increase the received count. It cannot count a sign-in twice. Each request takes at most ten seconds and carries at most 100 records or 64 KiB.

## Trusting a private authority

The scheduled task uses Windows trust. For a manual run of `Send-NetworkSignIns.ps1`, you can instead specify a private authority. The optional certificate handler compiles on every run. It checks the pinned authority, the host name and the chain without online revocation checks. Obtain the public root certificate and its SHA-256 fingerprint independently from the administrator. Verify the fingerprint against the DER certificate. On .NET Framework 4.7.1 or newer with per-handler certificate validation, put `Authority.cs` next to the sender and pass `-Authority C:\Panoptes\root.cer -Fingerprint $sha256` with the 64 hexadecimal digits. Only this client trusts that authority. Windows still checks the server name. The check fails closed if the feature is unavailable or the chain cannot be verified.

For older runtimes or a managed trust store, an administrator can deploy the verified root through Group Policy, or open `certlm.msc`, select **Trusted Root Certification Authorities → Certificates → All Tasks → Import** and import only the verified public root. This trusts the authority for the machine. Omit both optional parameters when using Windows trust.

## What the server sends

Each JSON post contains the time of the oldest Security event, an optional gap with start and end times, and a list of records. A record carries the event ID, time, record number, client MAC, port type, NAS identifier and address, authentication method and provider. A successful sign-in also carries the resolved account, SID, policy and two flags indicating a trailing dollar sign or a host/ prefix in the supplied name. A resolved domain account or UPN takes precedence. For a canonical directory path a supplied trailing dollar sign identifies a computer, a host/ prefix gives only an unverified name, and other names are shown by the last path component. A refused computer contributes only its supplied host name as identity. That name is unverified. Panoptes takes Ethernet and Wi-Fi only.

A successful wireless sign-in also carries what the access point sent as `Called-Station-Id`, if that's no longer than 512 bytes. By [RFC 3580](https://www.rfc-editor.org/rfc/rfc3580#section-3.20) that's the MAC address of its radio, a colon and the name of the Wi-Fi. Panoptes keeps the name of the last Wi-Fi each MAC address signed in to, since when, and the NAS that asked, for up to 90 days. The name has to be 1 to 32 bytes of printable text behind a MAC address. With anything else the sign-in still counts and only the name is missing. An older Panoptes ignores the field, and a script that doesn't send it yet still works.

Panoptes accepts up to 5,000 new records per key in a rolling minute. Replays do not spend the record budget. An empty or hint-only post costs at least one. Refused computer names have a separate allowance of 5,000 per minute. Excess hints are skipped so that successful sign-ins can continue. After ten minutes without a report, Settings marks the server silent and device pages warn that newer sign-ins may be missing. It refuses records over seven days old or over ten minutes ahead, with one exception. When an event is 50 to 70 minutes ahead, Panoptes uses its arrival time and warns about the server clock. Deduplication still uses the original timestamp. A valid response gives counts for accepted and refused records without disclosing inventory matches. Unrecognized addresses wait up to a day, with space for 20,000 pending records per server. At most 2,000 new people per server can be recorded in a UTC day. A server can add up to 50,000 new daily rows each UTC day, including at most 5,000 rows of refused computer names. Only the latest such name per MAC address, server and UTC day is kept. Up to 1,000 pending records can be hints. Up to four named policies are kept per identity, MAC address, server and UTC day. Additional policies and names longer than 100 characters share the reserved “(other)” group. Settings shows the last time a storage limit was reached and up to 100 log gaps per server. The doctor reports skipped records for 24 hours. Visitors and ambiguous addresses are excluded. Daily totals use UTC days. Those of people stay with the device, up to the last 150 days with a sign-in for each account, because [whose a device is](whose-devices.md) is worked out from them. Those of computers and refused names stay for 90 days. Sign-ins do not create, merge or mark devices as seen.

## Delivery checks

On disposable GitHub-hosted Windows servers, the installation test runs the actual SYSTEM task against an HTTPS receiver on loopback. It checks the first and automatic reports and that the bookmark moves on, changes the key, removes the task and files and removes the temporary test certificate. One refused sign-in with a made-up name gives the Security log something new, and the sender's own search has to find it after an older bookmark. It covers no real NPS events.

From the repository root, run the following in a disposable container. The delivery test makes a temporary copy with synthetic Windows events and an HTTP listener on loopback. The installer tests use a fake scheduler and temporary folders. The delivery test uses the sender’s HTTP client, lock file, process limit and bookmark replacement. This does not test Windows event filtering, certificate trust or the Windows PowerShell runtime.

```sh
docker run --rm --network none --memory 750m --cpus 2 \
  -v "$PWD/tools:/tools:ro" -v "$PWD/docs:/docs:ro" -e POWERSHELL_TELEMETRY_OPTOUT=1 \
  mcr.microsoft.com/powershell@sha256:62300a213a9293916333df2b014cd3a8f22fb0b0b65f2bb446aaf436bcf8c868 \
  pwsh -NoProfile -NonInteractive -Command '& /tools/nps/Test-TaskFiles.ps1; & /tools/nps/Test-PanoptesSignIns.ps1; . /tools/nps/Test-NetworkSignIns.ps1; & /tools/nps/Test-Authority.ps1; & /tools/nps/Test-Delivery.ps1'
```
