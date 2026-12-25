# Tags that devices get by themselves

**Context.** Everything with port 502 open is industrial, and nobody wants to tag that by hand, or to remember it for the next
one. So people can say: everything that this search finds has that tag.

**Decision.**

- **These tags are never among those that people give.** A device with one of those is kept for ever, because a person has
  said something about it. A device could get that by opening a port. So `tag_rule_matches` has them, with the rule that
  each is from, and they show up where the tags do that Panoptes works out from services: `rule_tags` in the index.
- **Several rules can give the same tag.** It goes when none does any more. The index only hears of a device if its list of
  tags is different.
- **A tag goes after 7 days in which a search has looked for the device and not found it.** A port that's open every other
  day would make it come and go otherwise.
- **Only a look that can tell counts.** The index has to have the device at least as new as the database does, with everything
  about it, and only then is it searched for once more, among those that weren't found. So no time passes while the index is
  away, is being built again, or is behind, or if it lacks something of the device (`search_gaps`), and nobody has to work
  out whether it is. If looks are far apart, each counts for 20 minutes at the
  most. A hidden device keeps its tags, because no search finds it.
- **If somebody changes a search, or switches it off, the tag goes at once.** They've seen who'd lose it. For a device that nobody
  can tell about yet, that's at the first look that can. The others have their 7 days again from then on.
- **A rule's search can't use `tag:` or `all:`.** One rule's tag could bring about another's, which brings about the first.
- **It can't use plain words either.** They also find notes, and the tags that people give, so a device could get a tag for
  what somebody has written about it. `name:` and `service.text:` do instead.
  Rules from before that are rewritten to the second, which is what plain words meant then.
- **A tag that an alert rule leaves out can't come by itself** (`port:23 -tag:approved`). A device could get it by opening a
  port, and nobody would hear of its telnet any more.
- **"Not this one" is kept by rule and device.** If two devices are merged, it goes for what they are together.
- **The rules have a loop and a lock of their own,** every 10 minutes, so that they never hold up an alert. A search can find up
  to 10,000 devices. They're changed 200 at a time, locked in the order that ingest locks them in. If somebody changes the
  rule meanwhile, what the search has found doesn't count.
- **Tags are compared by lower case and nothing else,** as in the index. See 20261223-api-many-at-once.md.
- **A key only gets the tags of rules that it could search by itself.** A tag says what the search found, so a rule with `vuln:`
  would tell a key about vulnerabilities that isn't for those. That goes by the list of filters for keys, so a new filter
  is covered. A key for scripts can't ask for such a tag either, not even if people give it as well: the index has them all in
  one place. Whoever makes the rule is told, and so is the script. Right after a change, nobody can tell what a tag is from, so keys don't get it for a moment.
- **Lookup keys that may only see some address spaces, or no services, don't get any:** what the search found can be in
  another one, or be a service.

**Measured** with 10,000 devices that all match: 2.4 seconds until they have the tag, 0.8 when nothing is different, and 0.8
until they've lost it.

**Rules out.** A column in `device_tags` that says who gave a tag. Its key is the device and the tag, so a person and a rule couldn't
both have given one, and everything that goes by that table would have to know about it.
