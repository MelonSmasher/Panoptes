# How alert rules run

**Context.** An alert rule is a saved search that somebody wants to hear about. Something has to run
it, remember what it found, and say what's new.

**Decision.**

- **The notifier runs them,** in `internal/notifier/rules`, every two minutes and one process at a time
  under an advisory lock. It searches the index like anyone else, and compares the result with
  `alert_rule_matches`. Matching each change as it happens would need a second way to run a query.
- **A match is a service, if the search is about services, and otherwise a device.** A service is known
  by its address, port and transport. One that was only overheard has its name instead of an address.
- **What a rule finds first is where it starts,** and no news. The same goes after its search has
  changed, and after it's turned on again.
- **A match that's back within a day isn't new.** Only time in which somebody looked counts, so an
  outage makes nothing new.
- **"Every time" repeats an alert** at most once in the rule's interval, and only if the match has been
  seen since the last one.
- **Everything new at one site is one event,** `rule.matched`, in the log and on the bus. It lists the
  first 20 matches and counts the others.
- **A rule is a trigger,** `rule_` and its ID. Subscriptions, summaries and limits work the way they do
  for the built-in ones.
- **What a rule ignores is remembered all the same,** so taking it off that list sets off no alert.
- **A search that finds more than 10,000 devices** makes the rule stop, with a message to narrow it.
  What it knew stays.

**What it rules out.** Alerts within seconds, and alerts about something that came and went between two
looks. The built-in triggers are there for that.
