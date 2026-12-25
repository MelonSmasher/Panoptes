# When a port that's refused doesn't count as closed yet

**Context.** A port that refuses a connection is closed, and the host itself says so. But a security system that has had
enough of a worker can refuse its connections in the devices' names. Then every port looks closed, and the next scans
would empty the inventory and tell people about hundreds of ports.

**Decision.**

- **If a worker finds ports closed on three devices within ten minutes, those closings wait for another look.** The
  ports go on counting as open, and nobody hears of them. The first two devices had theirs closed by then, so they come
  back within a minute.
- **People hear of a closing ten minutes later,** when it's clear that it isn't one of the first two of several. So nobody
  hears of one that's taken back, or of one whose port is open again by then. The event has the time of the closing.
- **The next look is 15 minutes later.** A port that's refused again is closed then, if another TCP port of the device is
  open. That shows that the worker isn't shut out. It goes by the time since the first look, whoever has asked for the
  second one.
- **If everything is refused again, there's one more look an hour later,** and then the usual ones. Many security systems
  shut somebody out for an hour, and each try can make that longer. The usual look on the next day settles it: after 20
  hours, a port that's still refused is closed. Either somebody wants the worker shut out, or the ports really are closed.
- **A port that's open at any later look isn't in doubt any more.** If nobody could look for three days, such as at a
  device that's switched off, the doubt ends too, and the port goes on as one that was open when last seen.

**What it rules out.** If a service is turned off on many machines at once, people hear of the first two after ten minutes
and of the others after 15, or after a day where nothing else is open. If a security system refuses only some of the
ports, and only after a while, the look 15 minutes later can still believe it. The history keeps that the first two
devices' ports were closed for a moment, because nothing is taken out of it. And if a worker is shut out by only one or
two devices, their closings count at once.
