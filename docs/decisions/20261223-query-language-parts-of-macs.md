# Parts of MAC addresses, and what the index knows about names

**Context.** People have the end of a MAC address from a label, or its beginning from a list of makers, and the
search only took whole ones. Names are next: a part of one should find a device too, and so should a note.

**Decision.**

- **A part has two pairs of digits or more, and a colon if there's no `mac:` in front.** `53:01` was a mistake
  until now, so nothing that's saved changes. `53-01` and `cafe` stay words that a service says.
- **It has to begin with a pair.** `53:01` isn't in `x5:30:1x`, though the digits are.
- **`·91:3f:a2` is the end of an address.** The names of devices that are called the same end in that. In `mac:`, four
  or five digits without anything between them are the end too, because elsewhere they'd be in too many addresses.
- **A part doesn't pick out one device,** so it only finds those that were seen in the last 30 days, unlike a whole address.
- **The index has each address with its ends** (`mac.part`). Any part is what one of these begins with, so it's found
  in order and not by going through all of them.

**The index has these now as well,** so that it's only built again once:

- **What a device is called** (below `hostname`): its words, what they begin with, and what's in them. The last two leave
  out the domain, since nearly all devices of a network share it. Letters and digits are split, so `pro` finds `uswPro24`.
- **Words of the tags that people gave it** (`tag_words`), without those from Panoptes.
- **Notes** (`note`). They aren't in `all:`, which is in searches that people saved before. Results and exports leave
  them out, and whoever may only see some address spaces gets none: nobody knows what a note says about the others.

**Three filters ask for them:**

- **`name:`** finds what a word in a name begins with, from two characters, and what's anywhere in one, from four. `note:` finds
  what a word begins with, from three. In quotes, both are whole words, so quotes stay when a query is written out.
- **`service.text:`** is what a plain word meant until plain words found names too, so what people had saved could go on
  meaning the same.
- **Plain words find names too:** see `20261223-query-language-plain-words.md`.

**Cost,** measured: 10,000 devices with names, MAC addresses and some notes take 2.7 MB in all. A part is found in 3 ms.
