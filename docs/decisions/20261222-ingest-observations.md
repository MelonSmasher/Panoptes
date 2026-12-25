# How observations reach ingest

**Context.** Eyes publish on `obs.>`. A lost observation can look like a device that has left,
so nothing may be lost without ingest knowing about it.

**Decision.**

- **The stream `OBS` is a work queue that refuses new messages when it's full,** rather than
  dropping old ones. The eye then keeps them in its own outbox, and if that overflows it sends a
  gap marker. Every ingest process shares the durable consumer `ingest`.
- The relay creates both, as it does every stream: ingest itself may only read. In a single
  process without authentication, `ingest.EnsureStream` does too, if ingest is first.
- **A message is acknowledged after its transaction has committed.** Evidence counts once by its
  own time, so a repeated message changes nothing, and there's no table of processed IDs.
- **Messages that can't be used are terminated, counted and logged:** malformed ones, those from
  a newer eye, and those about a target the eye isn't assigned to. A message that fails five
  times on its own, for no reason but itself, is given up too.
- **An eye's times are held to a minute after the bus got the message.** The bus's timestamp is
  the same for every delivery.

**What it rules out.** Reading old observations again: once they're acknowledged, they're gone.
Two consumers on `OBS` whose filters overlap.
