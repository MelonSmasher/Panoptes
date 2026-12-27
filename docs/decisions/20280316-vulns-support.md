# Published support dates

The mirror asks for the complete [endoflife.date release list](https://endoflife.date/api/v1/products/full)
once a day. The URL and generic client name are the same for every installation. No inventory
or product choices leave the installation. The [API specification](https://endoflife.date/docs/api/v1/openapi.yml)
identifies the [MIT licence](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE).
The file in the bundle carries the notice in internal/vulns/feed/endoflife.LICENSE.
Only structured release facts are copied. Descriptions, logos and other artwork are excluded.

The mirror records the schema version and generation time in vuln_sources. Each row in
vuln_support preserves the product, cycle, standard and extended dates, and the publisher's
nullable status flags. An explicitly unknown date and an ongoing release without a date
both leave the page blank. A failed download, a rejected snapshot or an absent optional
file leaves the last good copy in place. A replacement can withdraw a date. Bundle format
2 appends support.json.gz when available. Imports still accept format 1.

Only the current system fact can identify a product. The support_cycles function in
migration 20280318000000 is the list. Its rules are exercised by TestIntegrationSupport.

| System | Cycle | Condition |
|---|---|---|
| Windows 11 and 10, with an edition | Each release that the list has for it, and LTSC | The date of that edition. Only a directory says the edition. |
| Windows 11, without one | 21H2, 22H2, 23H2, 25H2, 26H2 | Both workstation and enterprise dates must be present and past. |
| Windows 10, without one | 1511, 1903, 2004, 21H1, 22H2 | They end for all editions at once. 22H2 requires the published extended date. |
| Windows Server | 2008 to 2025, not the annual channel | A fixed date, the end of extended support on Microsoft's own pages. Paid updates don't count. |
| Cisco IOS XE | 17.x train | Numeric patch with optional letter. A separate firmware fact must have the same rule. |

An extended date is the outside limit published for the release. It says nothing about a
particular subscription. Windows Server's dates are in windows_server_support, with the page of each, and need no
download. Most of its builds are also a PC's. Then the date is only there if Windows says which it is, by its sysObjectID
over SNMP, or if Active Directory has the computer: with the full name that the device says itself and a build that fits,
at the place where DNS leads, and enabled. Before a login, 23H2 says the same build as 22H2, and 25H2 and 26H2 the same as
24H2, so none of them has a date by that alone. A computer that has signed in to the network with its own account needs
none of this. Windows builds that can be an LTSC and have no edition, Ubuntu legacy support,
RHEL add-ons and vendor-specific appliance versions without a direct match are left out.
FreeBSD can identify the base of an appliance. IOS XE 16 support can vary by hardware.
Debian and OpenWrt lack reliable release evidence here. None of these are matched.
No date is inherited from a base OS, kernel, package or application.

Support runs through the published UTC day. Search stores dates so that midnight needs no
reindex. All three filters cover the inventory regardless of the default search window.
The term support:ending covers regular support ending today through six months from today.
The term support:paid means regular support has ended and paid updates for businesses are still offered.
Show both deadlines whenever both exist. For an unknown edition, report the last
deadline only once support has ended for every edition.
The term support:ended means the last published deadline has passed. Probable releases
have conditional wording beside the version and stay out of all three counts. Confirming
a system name never confirms a guessed release.

The upgrade clears inherited versions on earlier system choices and queues them for classification.
Classifiers and system edits take a shared support lock before locking a device.
This keeps them independent of other catalog imports.
The mirror compares the effective indexed dates before and after replacement under
the exclusive lock. It only requests reindexing and creates no vulnerability or alert.
