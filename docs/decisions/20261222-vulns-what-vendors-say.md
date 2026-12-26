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
  - "Before 8.2.2" alone often leaves out that older branches were repaired too (Redis, Envoy). Only the
    branch of the repair is likely. The same goes for each of several ranges without a start (MySQL). OpenSSH
    has no branches, so there it's all of them.
  - Ranges that end within one another, or that have no end, are only possible. If others in the same
    statement do end, the open one only says where all of it began (NGINX).
  - "8.4.0-8.4.13" is a range if both ends are in one branch. Oracle writes MySQL's like that. Otherwise the dash can
    belong to the version, or there were repairs on the way.
  - Commits, packages of distributions, and words such as "1.2 and earlier" aren't read.
- **Every match says who says so:** `nvd`, `vendor` or `both`. If the NVD has looked into a CVE and
  doesn't agree, or the vendor has said that no other versions are affected, the match is `disputed`.
  It's only possible then, and the page shows both sides. If they agree, whichever is surer counts.
- **What a vendor leaves unclear, the NVD can settle.** "Up to 9.0.1" doesn't say whether 8.4.13 was repaired. If
  the NVD's range for 8.4 ends before that, it was.
- **A vendor who says that no other versions are affected is only believed if all of what it says about the
  product can be read.** The part that can't be may be about just those others.
- **Changing the rules or the list fetches everything again.** Only what comes out is kept, and
  `vendor.Edition` stands for the rules. The old data counts until the new is complete, and nothing in
  it is news. A full load takes about half an hour. Without a connection, that has to wait for the next
  bundle.

**How good it is.** At all the versions where either of the two starts or stops being affected, the NVD
contradicts 4.3% of what comes out as likely. Most of those that were looked at are branches that the NVD
leaves out, or where it's off by one version. All of them count as disputed.

**Checked one by one.** 50 of the CVEs that only vendors describe, chosen at random, were compared with their
texts: none was likely for a version that its text doesn't name.

**What it rules out.** Matching by names that look alike. Alerts about versions that somebody only might
have meant.

**Notices.** What the NVD and the other sources ask for is in `feed.Attributions`, and shown wherever their data is.
