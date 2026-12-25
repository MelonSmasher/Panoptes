# Wire conventions for the shared contracts

**Context.** Every lane that reads what eyes and workers send builds on
`proto/panoptes/envelope/v1`, and these choices are hard to change once eyes are deployed.
The full wording is in the comment at the top of `envelope.proto`.

**Decision.**

- **Only inbound messages have an envelope:** observations, heartbeats, enrichment results and
  replies to commands. What central services send is bare: events, jobs, index triggers,
  commands and eye config.
- **IP and MAC addresses are bytes**, in network order, 4, 16 or 6 long. An address has one
  encoding, so comparing and checking it needs no parser. The cost is base64 in protojson.
- **`optional` means the source may not have reported it.** Unset is "not reported", and a
  set zero is a reported zero. A field without `optional` is one the producer always knows.
- **Enum value 0 is always UNSPECIFIED**, and never sent on purpose.
- **An enum value N and its oneof field 100 + N go together** in `Envelope`,
  `SnapshotChunk` and `PassiveEvent`. A reader that meets one it doesn't know terminates
  the message, counts and logs it, and treats it as no coverage, never as an empty run.
- **Additions don't change `schema_version`.** It goes up only when an older reader would
  misread a message.
- **Facts about a whole run go in the snapshot header.** A rows message only holds rows and
  single values, so merging the chunks in order rebuilds it.
- **Heartbeats, results and replies travel as `google.protobuf.Any`**, so this package never
  depends on another area's.

**Rules out.** Addresses as text on the wire, `reserved` ranges as room for growth (removing
one is a breaking change), and storing messages only as protojson, which drops unknown fields.
