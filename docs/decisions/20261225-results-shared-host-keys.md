# Devices with the same SSH host key

Machines that were cloned, or whose image came with a key, all have the same one. Whoever has one of them can pass for the others.
`ssh.shared:true` finds them, and a device's page says how many others have its key.

- **It's worked out every five minutes for all of an organization**, instead of whenever something changes. Who has a key depends on scans, on
  addresses that go from one device to another, on merges, and on devices that go quiet. Following all of that would be a lot of code for
  something that nobody waits for. An index by key makes it cheap.
- **Only devices that are there count.** One that's gone can be the same machine with another network card.
- **Several addresses of one piece of gear don't count.** They have the same SNMP engine, and its ID is made of a MAC address. Clones can have
  the same engine too, but theirs is a random number, so they do count.
- **Neither do two switches that share LAGs, nor the parts of a stack that has split.**
- **The key comes from the text that our own probe writes down**, from a line of its own. A server only has a say in the first line, so it can't
  claim another one's key to get it marked.
- **How many others there are isn't in the index**, only whether there are any. Otherwise, each new clone would have all others indexed again.
