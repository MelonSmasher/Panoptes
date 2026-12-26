# Network sign-ins from Windows NPS

On each Windows Network Policy Server, Panoptes reads who signed in to the network (Security event 6272) and who was refused (6273). It leaves NPS, auditing, groups, services, certificate trust and Windows policies alone.

## Install or update

If Panoptes uses its own authority, the download has its public root. Only the sender trusts it, and Windows' own store stays as it is. The scripts
from the source don't have it: see [Trusting a private authority](#trusting-a-private-authority). Any proxy must work for SYSTEM too.

1. In **Settings → Network sign-ins**, choose **Add a server**, enter a name and choose **Create the key**. Use a different key for each server.
2. Download the scripts there on the NPS server.
3. Open 64-bit Windows PowerShell 5.1 as an administrator in the folder with the download, and run the command that the page shows. It has your version in place of `dev`.
4. Paste the key with a right-click. PowerShell hides it.

```powershell
Unblock-File .\panoptes-signins-dev.zip; Expand-Archive .\panoptes-signins-dev.zip . -Force; .\panoptes-signins\Install-PanoptesSignIns.ps1
```

The installer makes **Panoptes Network Sign-ins**, a task that runs every minute as **SYSTEM**, and waits for Panoptes to accept a test report.
The first report starts at the newest event.

- **It stops if anybody else but administrators and you can change the folder,** such as on a network drive or in a new folder directly under
  `C:\`. Unpack the scripts under `C:\Program Files` then.
- **If the address is wrong,** set `PANOPTES_PUBLIC_URL` on the host and download again.
- **If it warns that NPS auditing is off,** Windows records no sign-ins, even though the test report succeeds.
- **From the Panoptes source,** copy the folders `tools\nps` and `tools\shared` instead. The installer then asks for the address, too.

**To update,** choose **Update the scripts** in Settings, do the same and press Enter when it asks for the key. To replace the key, paste a new
one. A disabled task stays disabled. If the test report fails, the installer rolls back the change. **If you change the address, the new destination starts at the newest event.**
When changing the registration or organization at the same address, revoke the old key, remove the sender and reinstall it so pending events
cannot go to the new registration.

The scripts and the key are under `Program Files\Panoptes-NPS\current`, and only SYSTEM and administrators have access to them and to the folder
`state`. **Anyone on this machine who can read the encrypted key file could decrypt it.** Protect backups too.

### Moving from another sender

The installer stops if a task of the same name or the folder is already there. It doesn't notice a task of another name. Remove the old one yourself:

1. Unpack the new scripts in another folder than the old ones. Have the key ready. Start the installer and wait at the prompt for the key.
2. In a second console, wait until the old task has finished a report. Then remove it the way it was set up. For a task with its own reader account, see [below](#remove-a-task-with-its-own-account).
3. If the old scripts are in `C:\Program Files\Panoptes-NPS`, empty that folder first and delete it. The new installation uses the same one.
4. Finish the prompt for the key right away. Check the first report in Settings and revoke the old key if you replaced it.

**Sign-ins between the old sender's last report and the new sender's first one are skipped,** so don't pause between these steps. If the new installation fails, the old sender doesn't come back by itself. Mend the cause and run the installer again.

### Remove a task with its own account

`Install-NetworkSignInsTask.ps1` made a task that runs as an ordinary reader account. In that account's console, check that the task points to your script. Then run this, which removes only its own files:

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

In the same administrator console:

```powershell
.\Get-PanoptesSignIns.ps1
```

**Working** means that the task is enabled, the last run succeeded or is still running, and Panoptes answered within three minutes. If Windows
overwrites events during an outage, they're lost, and Settings shows a gap.

If an installation stops during its test, run the installer again: until then the sender sends no sign-ins. It keeps the bookmark. If it asks
you to run the removal command below first, that discards the bookmark, **so sign-ins that weren't sent yet are skipped**. Revoke abandoned keys.

To stop reporting, choose **Revoke key** in Settings. Then remove the local task, scripts, key and bookmarks.

```powershell
.\Remove-PanoptesSignIns.ps1
```

Revocation keeps existing records. **Delete the server** removes its records from the live database. Backups can still contain account names, devices and sign-in times.

## Delivery

Windows may log each run's two PowerShell processes. At 60 KB a minute, a 15 MB PowerShell log holds about four hours. Check retention on this
server.

A run takes up to 45 seconds and follows no HTTP redirects. If the bookmark is unreadable, the sender reports a gap and starts again at the newest
record. After the log was cleared, overwritten or restored, it reads from the oldest record. A failed post can repeat records and increase the
received count, but not count a sign-in twice.

## Trusting a private authority

Panoptes' public root is `deploy/compose/secrets/ca/ca.crt`. Verify it against a SHA-256 fingerprint that the administrator gives you another way.
Then deploy it through Group Policy, or open `certlm.msc`, select **Trusted Root Certification Authorities → Certificates → All Tasks → Import** and
import only the verified public root.
**This trusts the authority for the machine.**

For a manual run of `Send-NetworkSignIns.ps1` on .NET Framework 4.7.1 or newer, you can trust it for this client only: put `Authority.cs` next to
the sender and pass `-Authority C:\Panoptes\root.cer -Fingerprint $sha256` with the 64 hexadecimal digits. There's no online revocation check.

## What the server sends

| Of | It sends |
|---|---|
| every sign-in | the event ID, time, record number, client MAC, port type, NAS identifier and address, authentication method and provider |
| a successful one | the account, SID and policy, whether the name looked like a computer's, and `Called-Station-Id` for the [name of the Wi-Fi](https://www.rfc-editor.org/rfc/rfc3580#section-3.20) |
| a refused computer | the host name that it gave, which nobody has verified |
| anybody else who's refused | the name as it was typed, and what Windows made of it: see [Refused sign-ins](#refused-sign-ins) |
| everything refused | NPS's reason, and the Wi-Fi's name or the switch's port |
| the log | the time of its oldest event, and gaps |

Panoptes takes Ethernet and Wi-Fi only. Visitors and ambiguous addresses are left out. Sign-ins do not create, merge or mark devices as seen.

| | How much, and how long |
|---|---|
| New records for each key | 5,000 a minute, and as many refused ones |
| Records that are too old or too new | More than seven days old or ten minutes ahead is refused. If an event is 50 to 70 minutes ahead, Panoptes uses its arrival time and warns about the server clock. |
| Addresses that no device has yet | They wait up to a day, 20,000 for each server, and of refused computers the last name of 1,000. |
| New people for each server | 2,000 a day |
| Rows for each server | 50,000 a day, at most 5,000 of them for refused computer names |
| Policies for each person, address and server | four a day. More, and names longer than 100 characters, share “(other)”. |
| Days with a sign-in | the last 150 for each account, with the device. See [whose a device is](whose-devices.md). |
| Computers, refused sign-ins, and the last Wi-Fi of an address | 90 days |
| On which MAC addresses each person was let in, also of visitors and of devices that aren't in the inventory | 90 days |

Days are UTC days. Settings shows the last time a limit was reached, and the doctor reports skipped records for 24 hours. After ten minutes without
a report, Settings marks the server silent, and device pages warn that newer sign-ins may be missing.

## Refused sign-ins

**Monitor → Refused sign-ins** lists who wasn't let into the network, on which device, where and why. Only administrators see it. In the search,
`signin.refused:<7d` and `signin.reason:"password expired"` find the devices.

**A name that nobody knows isn't kept,** because people type their password there by mistake. A name only stays if Windows found an account for it, or
if somebody has been let in with it before. Any other one is "an unknown name": it's in no table, no log and no backup.

| Reason | NPS's codes |
|---|---|
| Wrong password | 16, which is also for a name that there isn't |
| Password expired | 17, 33, 72 |
| Account locked | 36, 64 |
| Account disabled or expired | 34, 35 |
| No such account | 7, 8 |
| Not allowed by the server's rules | 37, 38, 48, 49, 65, 67 to 70 |
| Certificate not accepted | 73, 256 to 259, 264, 265, 267, 268, 272, 278 to 298, 300 |
| Way of signing in not accepted | 18, 19, 20, 22, 66, 269, 270 |
| The server couldn't check | 1, 2, 4, 5, 6, 10, 32, 80, 113, 116, 117, 261, 271 |
| Another reason | everything else, with its number |

| | How much |
|---|---|
| A row | one device, person, reason and place on a day, with how often. Up to five places are told apart |
| Rows for each server | 5,000 a day about people, 2,000 about unknown names, 5,000 about computers, and 200 for each device. More are only counted |
| Repeats | they always count in their row. After 500 a day for a device, one that the server sends twice counts twice |

**The alert "Password guessing"** is on without any setup. It goes off when, within an hour, 10 different names were refused on one device, or one
person's name was refused on 10 devices where it had never been let in. It says which device or whose name, and how many, but not which names were
tried. To count them, each gets a number of 65,536 by a secret that only the running program has. The numbers go after two hours.

## Delivery checks

This is for whoever changes the scripts. GitHub's Windows servers run the real installation with one refused sign-in and no real NPS. The following,
from the repository root, uses synthetic events and tests neither Windows event filtering, certificate trust nor Windows PowerShell:

```sh
docker run --rm --network none --memory 750m --cpus 2 \
  -v "$PWD/tools:/tools:ro" -v "$PWD/docs:/docs:ro" -e POWERSHELL_TELEMETRY_OPTOUT=1 \
  mcr.microsoft.com/powershell@sha256:62300a213a9293916333df2b014cd3a8f22fb0b0b65f2bb446aaf436bcf8c868 \
  pwsh -NoProfile -NonInteractive -Command '& /tools/nps/Test-TaskFiles.ps1; & /tools/nps/Test-PanoptesSignIns.ps1; . /tools/nps/Test-NetworkSignIns.ps1; & /tools/nps/Test-Authority.ps1; & /tools/nps/Test-Delivery.ps1'
```
