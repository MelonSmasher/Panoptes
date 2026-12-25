# A scan makes sure that the host still answers

**Context.** Some small devices hang after a few hundred connections. Some security systems have enough of a worker after
as many, and drop or refuse everything from then on in the devices' names. A scan went on to its end either way, and what
came out was wrong: it said that ports had closed.

**Decision.**

- **After every 250 ports, and at the end, one has to answer that has answered before:** one that was open if there is one,
  or else one that was refused. Of two that were open, one is enough. SSH comes last, since logins that end early can
  get the worker banned, and so do ports where others often answer in a host's place, and those of printers.
- **An open port that's refused is no sign of life.** That's what it looks like if a security system refuses in the host's name.
- **A port on which something else answers in the host's place is no sign either,** if the job knows of that and
  nobody has said that the port is the host's own.
- **While it asks, nothing new is tried.** That's a moment for a host that answers. If there's no answer, it asks again after
  10 seconds and after another minute. Then the scan ends: it's cut short, and says that the host stopped answering.
  Meanwhile, the worker goes on with its other jobs.
- **What came after the last sign of life doesn't count,** except for ports that were open. So nothing closes because of
  it. The same goes for a scan that's stopped or cancelled, or that runs out of time, since nobody knows then.
- The server keeps how many scans in a row ended like that, and the next one is at the usual time. Whatever happened
  there would only happen again two hours later.

**What it rules out.** If something refuses everything from the start, or if no port was ever open, that looks like a host
with nothing open. Closings on several devices at once are caught on the server (see closings-in-doubt).
