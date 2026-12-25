# How alerts are delivered, and where their secrets are

**Context.** Alerts go to places outside of Panoptes, with credentials that the database has to
keep. The web UI, the api and the deployment all depend on how that's done.

**Decision.**

- **The database is the queue.** The notifier turns an event into an `alerts` row and one
  `alert_deliveries` row for each place it goes to, in one transaction, and then acknowledges
  the event. Any number of notifiers claim deliveries there. The api writes a test message to
  the same tables, and reads the outcome from them. So the api never connects to the outside.
- **An alert about one event has the event's ID**, on every channel and for every attempt.
- **A delivery is given up after a day,** or right away if trying again is no use. Then it's
  `failed` until somebody has it tried again, and the events log has a `notification.failed`.
- **Too many alerts become one.** A channel gets ten of one kind within five minutes. The rest is
  summed up until there are fewer again, and it's the events that count, not what was sent.
  Conflicts, unknown DHCP servers and eyes have a higher limit of their own.
- **The notifier listens to the eyes itself.** The heartbeats in the database stop when the api
  does. A silence only counts while the notifier was connected to NATS, and after a gap every eye
  gets the full time again. It declares outages in `eye_outages`, and logs `eye.offline` and
  `eye.online`, which then become alerts like any other event. Eyes at a site that go within two
  minutes of each other are in one event.
- **A device that's gone while its eyes are offline** is left out for whoever hears about the eyes.
  Until that's clear, its event waits in NATS.
- **Secrets in the database are encrypted** by `internal/db/secrets`, with the key in
  `PANOPTES_SECRETS_KEY`. Every purpose has its own key, derived from that one, and what's
  encrypted only opens in its own row. To replace the key, put a new one on the first line and
  restart the api and the notifier. The notifier encrypts everything again when it starts, and
  then the old line can go.
- **A webhook's address is encrypted too,** because many services have a secret in its path or query.
  `config` only has the scheme and the host, which is also what the API returns. An address that can't
  be opened is never sent to. The notifier encrypts those from before that when it starts, so what's
  still in the database's files until Postgres reuses the space is as it was.
- **What somebody may not see, nobody returns.** The api can set secrets and not read them. A
  mail password has to be entered again when the server changes.
- **Reasons for failures are in our own words,** with the status code. What a server answered is
  only in the log.
- **Names from the network are marked as foreign** in `internal/notifier/alert`, up to the moment
  that a channel renders them. A new channel starts from `Text`, and never from a raw name. In a
  webhook, `title` and `text` are defanged, and the other fields have names as they were heard.
- **Slack and Teams are webhooks whose URL is the secret.** Whoever has it can post, so it's
  sealed like a password, never returned, and in no error or log. In Slack, names are in code
  spans. In Teams they're in `RichTextBlock`s, because a `TextBlock` takes its text for Markdown.
  Teams means a workflow: Microsoft turned the older webhooks off in May 2026. A workflow only
  confirms that it has a message (202), so `delivered` doesn't mean posted there.
- **One process runs the Matrix client**, under an advisory lock. Its keys are in
  `matrix_crypto`, encrypted. Each process that takes over raises `matrix_devices.epoch`, and a
  write with an older one does nothing.
- **The bot's device can't be brought back.** If its keys are lost, it takes a new access token,
  and then the recovery key once more.

**What it rules out.**

- A Slack app with a token, which could post to several channels. Each channel takes a webhook.
- Exactly-once delivery. Receivers tell repeats by the ID.
- A channel that can't be used by several notifiers at a time, unless it has a lock like
  Matrix's.
