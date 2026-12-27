# Data about vulnerabilities, and who has them

**Context.** Vulnerability data is public, large, and comes from three places on the internet.
What it says about somebody's devices is private. The indexer, the api and the notifier all read
the result.

**Decision.**

- **Eleven tables have no `org_id`:** `vuln_sources`, `vuln_bundle`, `vuln_cves`, `vuln_support`,
  `vuln_distro_fixes`, `vuln_cve_products`, `vuln_cve_named`, `vuln_kev`, `vuln_epss`, `vuln_nvd_load` and `vuln_nvd_incoming`. They're
  copies of public data, and how far each copy has got. The rule about `org_id` is there to keep
  one organization's data from another, and a public CVE belongs to nobody. `internal/db` lists
  them by name, with a reason for each.
- **References go one way.** An organization's rows refer to public ones, never the reverse.
- **Only the role `vulndata` writes those tables.** Its login belongs to `panoptes_vulndata`, which
  can do all that `panoptes_app` can, and that. Every other process only reads them.
- **`vulndata` is the only one that connects to the internet,** and only to
  `services.nvd.nist.gov`, `www.cisa.gov`, `epss.empiricalsecurity.com`, `endoflife.date`,
  `security-tracker.debian.org` and `security-metadata.canonical.com`, over HTTPS. So it runs in
  a process of its own, and only when it's asked for.
- **New data counts only when it's whole.** It's checked first, and then replaces the old in one
  transaction. A load of the NVD takes many requests, so it's kept aside until the last one, and
  goes on where it stopped.
- **Nobody's clock is trusted alone.** A load of the NVD is complete up to the NVD's time or this machine's,
  whichever is earlier. Lists that are dated more than a day ahead are refused. Data from the future that's
  there already doesn't keep out what comes after it, and the CVEs are all fetched again.
- **The queue is written last,** because whoever changes a service has to wait for its row, and the first
  load takes a minute to write.
- **Records that can't be read are named** in `vuln_sources.unread`. An older form of them may still be there.
- **Whoever changes a service needn't know about any of this.** Triggers put the device in
  `vuln_queue`, and so does every change of the public data that matters for it. `vulndata` works
  through the queue.
- **One view says whose a service is:** `service_holders`. A device has the services at its address while nobody
  else seems to use that, and once it's gone altogether, those that it had. An address that it has given up
  is nobody's. The search index, the pages, and whoever compares services all read it. Triggers put a device in
  the queue when an address starts or stops counting for it, which is never news by itself.
- **A device has a turn at a time.** One with MySQL on 256 ports took the engine almost three minutes and 400 MB, and
  everybody else waited. Now a turn is 10,000 pairs of a service and a CVE, which takes a few seconds on a busy
  machine, and then the device goes to the end of the queue. Most devices need one turn. If something changes in the
  middle, another round begins where the last one stopped, so changing all the time neither keeps software from
  being compared nor keeps people from hearing of it.
- **Whoever is much work waits.** A device may cause 1,000 written matches in a second. `vuln_spent` notes what's more,
  and it has no turn until that time has gone by. Where nobody else waits, that only delays its own matches: the
  worst one that was measured took five and a half minutes the first time.
- **The queue remembers what's news.** A device can be in there for a scan and for new rules at the same time.
  `vuln_news` has the services and CVEs that something has happened to. People hear of those at once, and the
  rest goes into a digest.
- **The first data has to be about as large as it should be,** because there's nothing to compare it
  with. Less than 250,000 CVEs that can be read, 1,000 of KEV, or 250,000 scores isn't all of it. The same goes for
  what's in a bundle.
- **A match is `likely` or `possible`.** It's possible if something about the version isn't known,
  and `caveats` says what. Software from a distribution is only possible as a rule, because
  distributions repair old versions without changing the number. Two exceptions are further down. The system tells, or the version itself
  (`1.2.3-4ubuntu5`). Only likely ones cause alerts.
- **If a CVE needs a certain system, something has to speak for it.** `platform` says `unconfirmed` if that isn't
  known for sure. The match is still likely if only the system's version isn't known, or if any Linux will do and
  nobody has said what it is. Otherwise, it's possible, with the caveat `system`, and the page names the system.
  Until December 2026 it was likely, too. Then a way into OpenSSH that only works on Alpine Linux was exploited, and
  every switch with an older OpenSSH raised that alarm.
- **A hole in a program next to the server isn't the server's.** The NVD has one name for sshd, ssh, scp and
  ssh-agent. What was found on the port is sshd, so a CVE that's only about the others is possible, with the caveat
  `client`. The start of its text tells: `match/words.go` has how OpenSSH, Dropbear and Oracle write it, and a few that were
  read one by one. What doesn't fit counts as the server's. If only the text of a CVE changes later, nothing is compared again.
- **What only matters with HTTP/2 is possible if the server doesn't offer it.** A scan offers HTTP/2 in every TLS handshake
  and keeps what was agreed on, and Apache httpd announces it in its headers without TLS as well. So nothing more is
  sent. nginx has no such sign on a port without TLS: asking it for an upgrade would always get a no, because it only takes HTTP/2 without
  asking. `match/http2.go` lists the CVEs, by hand: each one's text says it. Versions from before a server could speak HTTP/2 don't have them at all.
- **A few CVEs of SSH servers were read by hand, too.** The NVD's ranges name every OpenSSH, and the text says that it only matters on macOS or
  QNX, or with GSSAPI. `match/byhand.go` has them, with the words that say so. Terrapin goes by the ciphers and MACs that the server
  offers, which every scan has seen: without ChaCha20, or CBC with the MAC afterwards, or if the server prevents it, nobody can use it.
- **What's on a switch or a camera is its maker's, and no distribution's.** OpenSSH 8.0 without another word is Red Hat's on a computer,
  and on a switch it's what the maker has put there. So the matcher asks who has made the device, once that's certain. Makers that also sell
  computers don't count, and whatever names its distribution itself is still that one's.
- **What to do is one line for each piece of software:** "Update X to Y." Y isn't the highest version in the
  list, but the lowest one that no record about the product is sure about, so that nobody updates and finds the next
  list. `match.RepairOf` asks the matcher itself, once for each version that a record names, so everything that holds for
  a match holds here. It's worked out when somebody opens the page. If the records of a branch all begin after this version,
  the maker doesn't look at it any more, and the page says so: an SQL Server without the last service pack would
  look healthier than one with it.
  If the text of a CVE goes on to a later version than its range ("through 2.7.11", and the range ends with 2.7.10), nobody is sent to the
  version after the range: the page says that no version with the repair is known, unless another record names one.
- **Many servers don't say who built them.** If another service of the device names a system that comes with
  its own software, or Apache httpd says "Linux" of any kind, this one counts as that system's too. It may miss
  an alert for something that somebody installed by hand. The other way around, everything on every Rocky
  Linux would raise alerts for what was repaired long ago. Rocky Linux's own SSH doesn't say where it's from,
  so the four versions that Red Hat's systems have had since RHEL 7 count as theirs. Debian and Ubuntu can be
  told to leave their name out, too, but they still say "p1", which OpenSSH's own server never does. Which of the
  two it is follows from the version, as far as only Ubuntu has had it.
- **That's only for what a system can have built.** Nearly every host has SSH from Ubuntu, Debian or Red Hat's
  family. `match/built.go` lists what no distribution has, such as Jenkins, SQL Server and newer versions of
  Elasticsearch and MongoDB, with the last version that one had. It also has the packages that always name
  their distribution, such as Ubuntu's nginx: without the name, it's from elsewhere. The archives were asked
  in December 2026. Whoever adds a product to the scanner looks there, too.
- **It's only a doubt while somebody repairs it.** `match/repairs.go` has Debian's releases, by the versions that only
  they had, with the end of their long-term support. What was published later is likely, although some pay
  for longer support. Ubuntu's longer support is free for a few machines, so it isn't in there, and neither is Red Hat's.
- **When a Debian or Ubuntu SSH banner names its exact package revision, its distribution's tracker decides.**
  `vulndata` mirrors Debian's Security Tracker JSON and Canonical's per-release Ubuntu CVE OVAL once a day at a
  random minute (conditionally, one at a time, streaming, filtered to `openssh`), and offline bundles carry them too.
  Package versions are compared by Debian Policy 5.6.12, with the epoch (`1:`) that the banner leaves out. An entry with
  another epoch decides nothing. Debian 13's sshd says 10.0p2 and its package is called 10.0p1, so `cpe/dpkg.go` has both
  for each release. Repaired and explicitly `not_affected` CVEs disappear; confirmed unrepaired CVEs lose the
  `packaged` caveat and become `likely` (for Debian `open` entries without a fix version, only when urgency is `low`,
  `medium` or `high`, there is no `nodsa`, and the NVD's version range matches too). Release-day builds, backports,
  FIPS, Raspbian, ignored/postponed/undetermined entries and any CVE missing from a feed stay `possible`. After seven days without news from a feed, only what was repaired still counts. If a
  scan has just seen that Terrapin is possible, the banner doesn't change that. The first load
  and rule bumps route into the digest so nothing floods alerts.
- **OpenSSH for Windows from GitHub is what its makers have released,** because Windows doesn't update it. Its banner is the
  same for 9.8.1, 9.8.2 and 9.8.3, so a repair that only came with one of those looks as if it were missing.
- **Some packages take over their makers' new versions:** MariaDB, MySQL and PostgreSQL. If a newer version of the
  same branch was still affected, or repaired it, we take it that an older package has no repair, and the match is likely.
  Nobody promises that: a distribution may still have put a single repair into an old version.
- **Applications that are known by their pages count, too.** The rule for a page says what the NVD calls the application, and
  whoever stores the service adds that name with its version. If the port names another server, such as nginx in front of Grafana,
  that one passes it on, and the match is possible. `match/built.go` has which systems build these applications: Nextcloud in Debian's
  Apache isn't Debian's.
- **What Panoptes learns is no news.** When a version of it knows a name that the one before didn't, nothing has happened to the
  devices. Package `learned` stores that so that it goes into a digest, like new rules.
- **What a server leaves out makes the match possible.** CUPS only says 2.4, and OpenSSH's own servers say 9.3
  for both 9.3p1 and 9.3p2. `cpe.numbers` has how much of a version each product has to give.
- **Some products need rules of their own:** SQL Server, which the NVD names by the year, Jenkins with its two
  lines, BIND with its edition for customers, and Jetty, which adds a day. Whoever adds another name for a product reads its CVEs first.
- **A criterion for every version there is makes a match possible, not likely.** 19 of 6,700 CVEs about
  software that the scanner knows are like that, nearly all from before 2015. The newest OpenSSH would
  have three of them forever.
- **Unless attackers use it.** Then nobody can wait until somebody names a version that repairs it, so a match
  with no other doubt is likely, and the alert says that no repair is known. The same goes for a vendor's
  range without an end. Of 1,861 entries in CISA's catalog, four are only like that, and none of them is
  about software that the scanner knows. The NVD can also say nothing about versions at all, as for 31
  others. That stays possible: one of them is a mistake in Debian's packages of Redis, which no other Redis has.
- **`match.Rules` stands for the rules.** Whoever changes what they give raises it, and a test makes sure
  of that. `vulndata` then compares every device again when it starts. That goes into a digest and causes
  no alerts, because nothing has happened to the devices. The digest and the events say that it was the rules, and
  not new data.
  While Panoptes is upgraded, an old process may still be there. Rules only go up, and whoever has older ones
  than an organization leaves its devices alone. Processes from before `vuln_rules` had numbers don't know
  that, so they have to be stopped first, as Compose does.
  Whoever returns to the version before has to take the number back, or nobody compares anything any more.
  `upgrade.sh --back` does, once the newer version has stopped. The old one can't tell that from an upgrade by
  itself, so it only warns after 15 minutes, and the doctor says what to do.
- **A load has a number,** and counts for nothing once that's gone. A bundle can be imported while pages are being
  fetched.
- **Software without any version matches nothing.**
- **What a device runs itself is compared, too,** if it says which version that is, such as EXOS on a switch that
  nobody scans. `match.Runs` lists the systems. Each is only in there once somebody has read its CVEs and tested them
  with real records: makers count in their own ways. It takes what `device_facts` is certain of. Distributions aren't
  in there, because they repair old packages, and neither is Windows, which doesn't say its update level. These
  matches are in `vuln_device_matches` without an address and a port. A version that's known for the first time
  is no news. Another one later is.
- **ESXi goes by its build.** Update 2 and update 3 of 8.0 get repairs side by side, so 8.0.3 alone says little, and a higher build of
  update 2 can lack what a lower one of update 3 has. If VMware's record names the build that repairs a release, that decides, and the
  NVD's list isn't asked. If it only names one for a newer update, a later build of the older update is possible (`older_line`).
  Otherwise it's the NVD's list of releases, by the builds in `match/esxi.txt`: what came before an affected release of the same or a
  newer update is affected, too, because the list has gaps. For 6.x, there are only months, and the last one listed is only possible.
- **If somebody connects a new device, and attackers already use one of its vulnerabilities, people hear of it
  at once.** Everything else from its first scan goes into a digest. That needs an event `device.new` that was
  news. A device that was there when Panoptes came has none, and all of it goes into the digest about its
  network. What new data or new rules bring to light goes into a digest too, exploited or not.
- **Suppressions belong to a device ID** as it was at the time. `device_aliases` leads to the one that
  it's part of now.

**How it was checked.** In December 2026, against all 432,000 CVEs that aren't rejected:

- Every version that a criterion names for one of the scanner's 71 products, in every form that a server gives
  it: 77,000 checks. All that are affected are found, but for 14, and those are right: they're repaired, or
  for another edition. None of those that are repaired is likely.
- 80 real servers, whose answers are in `match/testdata/servers.json`. `servers.txt` has what comes of them, and
  what becomes of those that were alone next to SSH from four systems. For the newest versions of 36 products, only
  what's really open is likely. 14 of the products never give a version, so nothing is ever found for them: Envoy,
  MinIO, GoAhead, Pure-FTPd, Postfix, Dovecot, Cyrus, Exchange, Gitea, Plex, Kibana, Samba, PostgreSQL and
  Net-SNMP.

**What the sources ask for.** `feed.Attributions` has the texts, and whatever shows the data shows them.

- NVD: a notice that the product isn't endorsed by the NVD, and at most 5 requests in 30 seconds, or 50
  with a key.
- KEV is in the public domain (CC0 1.0). The logo of CISA can't be used.
- EPSS: attribution to FIRST.

**What it rules out.** Showing a match as a proof. Matching in the search index. An organization
with vulnerability data of its own.
