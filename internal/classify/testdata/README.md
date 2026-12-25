# Devices to measure the rules with

All of these devices are made up, in the shapes that real ones have. `type` is what a device is. Some hardly say anything, and
"unknown" is a good answer for those. The `.txt` files have the results with the current rules, and the tests keep them current.

**Those results look better than the rules are.** The devices and the rules have the same author. What counts is how a set did
the first time, before anyone changed a rule because of it:

| Set | Devices | Right | Unknown | Wrong | Precision |
|---|---|---|---|---|---|
| `measure`, written before the rules, but known while writing them | 264 | 97% | 3% | 0.4% | 99.6% |
| `others`, written after the rules, from other products | 76 | 51% | 38% | 11% | 83% |
| `last`, written after the rules were changed because of `others` | 47 | 64% | 21% | 15% | 81% |

So expect about four in five of the types to be right, until the rules have met real devices. After `last`, rules that only look
at the manufacturer were made weaker, and that hasn't been measured with devices that nobody had seen. The same goes for rules
that look for ordinary words, which were `certain` until version 2. None of the devices here got another type by that.

To measure again, write a new set before looking at the rules, and add its first result to this table.
