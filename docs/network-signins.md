# Network sign-ins from Windows NPS

A Windows Network Policy Server can tell Panoptes who signed in to the network on which device, and who was refused.

## Install or update

1. Under **Settings > Network sign-ins**, press **Add a server**, and create a key for each server.
2. Download the scripts there, into a folder under `C:\Program Files` on the NPS server.
3. In that folder, run the command that the page shows in 64-bit Windows PowerShell 5.1 as an administrator. It looks like this:

```powershell
Unblock-File .\panoptes-signins-dev.zip; Expand-Archive .\panoptes-signins-dev.zip . -Force; .\panoptes-signins\Install-PanoptesSignIns.ps1
```

4. Paste the key with a right-click.

It makes a task that runs every minute, and sends a test report.

If it warns that NPS auditing is off, Windows records no sign-ins until you turn that on.

**To update,** press **Update the scripts** on the same page, run the new installer, and press Enter when it asks for the key.

**If another sender runs there already,** have the new key ready, remove that one's task, and install right after that. What happens in between isn't
reported.

## Check or remove

```powershell
.\Get-PanoptesSignIns.ps1
```

To stop, press **Revoke key** in Settings, and then:

```powershell
.\Remove-PanoptesSignIns.ps1
```

What was reported stays until you press **Delete the server**.

## Trusting a private authority

The scripts that you download from Panoptes trust its certificate by themselves. If you run `Send-NetworkSignIns.ps1` from the source, copy
`deploy/compose/secrets/ca/ca.crt` from the central host, put `Authority.cs` next to the sender, and pass both the file and its SHA-256 fingerprint:

```powershell
.\Send-NetworkSignIns.ps1 -Endpoint https://inventory.example.net/api/v1/network-signins -StateDirectory C:\Panoptes\state -Authority C:\Panoptes\root.cer -Fingerprint $sha256
```

## What Panoptes keeps

| What | How long |
|---|---|
| Who signed in on each device | the last 150 days with a sign-in for each account |
| Who was refused, where and why | 90 days |
| On which MAC addresses each person was let in | 90 days |

A device that's let in and that nobody knows gets into the inventory, without an address: up to 10 a day for each account. Nobody is alerted until
something else sees it.

A refused name is only kept if there's an account for it, because people type their password there by mistake.

## Which Wi-Fi a device is on

A sign-in names the Wi-Fi and a switch the VLAN, so Panoptes learns which Wi-Fi leads to which VLAN. A name counts for a VLAN once two devices confirm it and a quarter of the devices behind access points there have signed in. Access points that are read over SNMP also say what their Wi-Fi is called, if they answer the standard table or are made by UniFi or MikroTik. `wifi:"Example"` finds the devices, including those that are only in such a VLAN behind an access point.

## Refused sign-ins

**Monitor > Refused sign-ins** lists who wasn't let in, on which device, where, why and by which policy. In the search, `signin.refused:<7d` and
`signin.reason:"password expired"` find the devices.

The alert "Password guessing" goes off when, within an hour, 10 names were refused on one device, or one person's on 10 devices.
