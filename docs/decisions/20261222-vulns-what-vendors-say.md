# What vendors say about the versions that a CVE affects

**Context.** The NVD gets to most new CVEs late or never. Of those from December 2026 for software that
Panoptes can recognize, and that their vendors describe clearly, the NVD had said which versions are
affected for 18 of 315. For November it was 86 of 424. But it passes on what the vendor, or whoever
else gave out the ID, has written: names and versions as somebody typed them, which nobody checks.

**Decision.**

- **Package `vendor` turns these statements into the NVD's own form,** and package `match` compares
  both in the same way. They're kept in a column of their own, `vendor_configurations`.
- **Names come from a fixed list,** `names.txt`. Nothing is guessed while it runs. A product that
  isn't in there has no vendors' statements. Most names come from CVEs for which the NVD has named the
  same product.
  `go run ./internal/vulns/vendor/vulnnames` proposes more from the NVD's yearly files: names for which the vendor and the NVD
  end their ranges at the same versions, whatever they look like. It also says if a name in the list stands for
  something else by that. A person reads each line before it goes in.
- **A name in the list can have one number that changes,** written `#`. Microsoft names SQL Server by its year
  and its newest update: "Microsoft SQL Server 2022 for x64-based Systems (CU28)". All the rest has to be the same.
- **SQL Server has two lines in each year,** and their repairs differ: "GDR" only gets repairs of vulnerabilities, and has
  the lower numbers, "CU" gets everything. Sometimes Microsoft has both begin with the year. Then a server with every
  GDR repair would be affected up to the newest CU. So whatever is about a CU begins with the first one of that year.
  `firstCU` has them, and a new year needs its line there and in the list.
- **SQL Server with a service pack isn't read.** Microsoft has "2016 Service Pack 3" begin with the year, but doesn't look at
  what's older than that service pack.
- **A statement without a vendor (`n/a`) only counts if the product's name belongs to one product.** Those are
  marked in the list. "HTTP Server", "Redis" and "Squid" are names that others use too.
- **Whatever isn't clear is left out,** and what's only clear in part makes a match possible, not
  likely. Only likely ones cause alerts. The rules come from comparing 3,600 CVEs that have both:
  - A plain list of versions often has the *repaired* ones in it (Samba, Moodle, PHP). It only counts in
    records that also say what's unaffected, or how the versions are counted.
    Next to ranges that can be read, a single version is affected itself, as in Oracle's "8.4.0-8.4.13, 9.7.0-9.7.4, 26.10". The NVD says the
    same in each CVE that both describe.
  - "Before 8.2.2" alone often leaves out that older branches were repaired too (Redis, Envoy). Only the
    branch of the repair is likely. The same goes for each of several ranges without a start (MySQL). OpenSSH
    has no branches, so there it's all of them.
  - "Before 7.13.1.70, before 8.3.1.30" says that 7.13.1.80 has the repair: whatever comes after the repair of its own branch isn't affected.
    The NVD says the same for 586 of 616 such versions. In most of the others, it had left out that the branch was repaired by itself. Where
    it disagrees, the match stays, and is disputed.
  - Other ranges that end within one another, or that have no end, are only possible. If others in the same
    statement do end, the open one only says where all of it began (NGINX).
  - "8.4.0-8.4.13" is a range if both ends are in one branch. Oracle writes MySQL's like that. Otherwise the dash can
    belong to the version, or there were repairs on the way.
  - "From 24.14.0 up to and including 24.14.0" only says that this version is affected, and not that those before it
    aren't. Node.js writes that for the last one of each branch. Next to real ranges, it's meant as it stands.
  - Grafana's and Forgejo's own ranges are only likely in the branch of a version that they call repaired: "before 11.6.14" says that somebody has
    looked at 11.6. Older branches in the same range, and "through 17.0.4", are only possible. Of what's likely by this, the NVD contradicts
    a quarter, in nine CVEs. All nine were read, and Grafana was right in each.
  - Grafana repairs a version once more as "11.6.14+security-04". Where the vendor names one of those, it's compared as it stands. The NVD leaves
    the ending out.
  - Many write words where one version belongs: "7.30.10.50 or later" for the repaired one, "1.2 and earlier", "8.4.x before 8.4.5". `wording.go` has
    those that can't mean anything else: where the NVD ends a range at the same version, it agrees in 97 of 100 CVEs or more on whether that
    one is affected. The rest stays out, such as "through 1.2", which one in five means as the repaired one, and the log of each import says
    how many that were.
  - "1.43.7, 1.44.4, 1.45.2" is the repair of each branch, if the record is one of the newer form. Nothing is said about branches in between.
  - "4.*" is the end of a branch, by the rules of the CVE program. Node.js isn't read like that: it has every branch that has ended as affected,
    and the NVD says no in six of ten cases.
  - Dell writes the build behind a version of PowerStore. Each version has only one, so it's cut off.
  - VMware writes ESXi80U3d-24585383 for 8.0.3 with that build, and "9.1.x.x" for all of 9.1. The patches of 6.7 have no build in their
    names, so those aren't read.
  - Commits and packages of distributions aren't read.
  - Many CVEs in Junos are only about some of Juniper's machines. Juniper names their series ("SRX Series", "EX2300/EX3400 Series"), and the NVD
    lists models. A device of another series doesn't have them. The same series with another number is a doubt, and so is a device whose model
    nobody knows, or only probably. If a part of a platform can't be read, it's about all of them, as if Juniper named none. A stack has what
    any of its models has, and one that can't be read rules nothing out.
  - "22.2-EVO" without an end is all of 22.2, and 25.2X100-D35 is a repair in a line beside the others. If an entry for PAN-OS or Junos can't be
    read, but names a branch, all of that branch is possible. Whoever is on it mustn't look healthy. It takes nothing away from the other
    entries: what they say is affected, or repaired, stays.
  - "Affected before 23.2R2" and "unaffected before 22.1R1" in one record of Junos or PAN-OS says where it began. If an entry for what's
    unaffected can't be read, only the branch that it names is in doubt. The same goes for versions that the record calls unknown.
    Such an entry never makes any version surer, and none healthy. A test with records that are made up at random holds that.
  - A repair of one release, such as 11.1.2-h1, says nothing about 11.1.3 if another entry leaves that open.
  - For Arista's switches, the NVD lists the models. One that's on the list is one of them, however its number is written. The list rules nothing out
    for the others: it's of one day, and often names the cards of a chassis.
- **Every match says who says so:** `nvd`, `vendor` or `both`. If the NVD has looked into a CVE and
  doesn't agree, or the vendor has said that no other versions are affected, the match is `disputed`.
  It's only possible then, and the page shows both sides. If they agree, whichever is surer counts.
- **What a vendor leaves unclear, the NVD can settle.** "Up to 9.0.1" doesn't say whether 8.4.13 was repaired. If
  the NVD's range for 8.4 ends before that, it was.
- **A vendor who says that no other versions are affected is only believed if all of what it says about the
  product can be read.** The part that can't be may be about just those others.
- **What vendors write is kept, about every product.** So changing the rules or the list needs no download:
  the statements that are there are read once more, also where there's no connection. `vendor.Edition` stands for the
  rules. That goes on in the background, a thousand CVEs at a time, and holds up nobody who compares devices. If it's
  interrupted, it goes on from there. The old data counts until all of it is done, and nothing in it is news.
  - Commits are left out, because no software says which one it is. Only that there were some is kept, since it means
    that the rest isn't all there is.
  - `vuln_sources.kept_as_of` says up to when the statements are complete. A version of Panoptes from before they were kept
    doesn't move it. If it isn't the same as `as_of`, everything is fetched once more, in about half an hour, or
    comes with the next bundle. Then what was published since the data before is news like any other, and the rest
    goes into a digest.
  - A bundle has the statements in it. Whoever imports one from an installation with other rules reads them by their own.
    Older versions of Panoptes can still import it, and leave them out.

**What nobody can compare is shown by name.**

- **A product of the list that somebody names without versions that can be read is kept,** in `vuln_cve_named`, with
  their own words about the versions. It's gone once the versions can be read, the NVD has looked into it, or the CVE is rejected.
  From October to December 2026, that was 16 of 1,203 new CVEs that name something on the list.
- **Software goes by its own name, and not by the service's.** nginx in front of Jenkins has the names of both, and the
  service is called "Jenkins 2.440". What a proxy surely passes on is left out, because people would look on the wrong machine.
- **A device's page asks for it when its list is opened,** in a call of its own. Nothing is written for the device, so new data costs nothing, however many
  devices there are. The page also has what's new for software that doesn't say its version.
- **It's no match.** It's in no count, no search, no trend and no export. All of those mean that a
  version fits. Otherwise, everything with an Apache httpd that hides its version would turn up in them from one day to the next.
- **It causes no alerts, unless attackers use it.** If CISA's catalog has one that names software of a device, that's an
  alert of its own, `kev_named`, once for each device. The software has to say its version, and not be passed on by a proxy.
  Whoever is told of that isn't told again when the versions come and this one is among them: it counts as told in
  `vuln_device_cves`. Whoever heard of exploited vulnerabilities before hears of these too, until they choose otherwise.
  What was there on the day of the upgrade goes into a digest: `match.Rules` went up for that.
- **It doesn't stay forever:** 180 days for what can't be read, because the NVD had looked into all of it after five months, and
  90 days for software without a version, because the page isn't a list of everything that it ever had. What attackers use
  stays, if nobody can read its versions.

- **Synology's versions have a build and an update** (`7.2.1-69057-2`), and each release is repaired by itself. Most of these ranges are in
  no other place: the NVD has none for 48 of the 58 holes in DSM of the last three years. A device that only says its build may have
  the update or not, so that's possible.

- **A maker's own notice counts more than the NVD and the CVE's record, if a person has read it.** `match/notices.txt` has those, each
  line with the versions and the link. The NVD had the repairs of four holes in EXOS wrong, one of them critical, and Xerox's record
  has the repaired versions as the affected ones. Of five CVEs in Grafana, the NVD has it the wrong way round, too. Those lines have a mark: they only
  count until the NVD has put it right. It isn't a rule for what
  vendors say in general, and nothing gets in there by itself. Where the list doesn't speak about a version, all of the above holds.

**How good it is.** At all the versions where either of the two starts or stops being affected, the NVD
contradicts 4.3% of what comes out as likely. Most of those that were looked at are branches that the NVD
leaves out, or where it's off by one version. All of them count as disputed.

**Checked one by one.** 50 of the CVEs that only vendors describe, chosen at random, were compared with their
texts: none was likely for a version that its text doesn't name.

**What it rules out.** Matching by names that look alike. Alerts about versions that somebody only might
have meant.

**Notices.** What the NVD and the other sources ask for is in `feed.Attributions`, and shown wherever their data is.
