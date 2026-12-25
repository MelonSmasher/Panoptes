# Saved searches, reports, exports and alert rules

**Context.** People come back to the same questions, take the answers elsewhere, and want to hear when
an answer changes. The web UI builds on these calls.

**Decision.**

- **A saved search keeps two texts:** what was typed, and what it meant that day, written out with every
  default. The second one runs. A new default or another setting doesn't change what's saved.
- **Shared or private.** Everybody sees a shared search. Its owner and administrators can change it, but
  only the owner can take it back. Nobody else can tell that a private one exists.
- **A new installation has a few,** and they're added once. Whoever deletes them is rid of them.
- **A report is made of counts.** Every row carries the query that finds its devices, so the page can
  link to it, and a row's parts are the same report on that query. Up to three filters.
- **`GET /api/v1/export` is a plain request** and not a call, so that the browser can write the file as it
  comes. It reads one view of the index, page by page, up to `PANOPTES_EXPORT_DEVICES`. Four can run at
  a time.
- **Half a file never passes for a whole one.** If something fails in the middle, the connection breaks
  off, and the download fails.
- **No cell is a formula.** One that starts with `=`, `+`, `-`, `@`, a tab or a line's end, or a wide form of
  those, gets an apostrophe in front. Most of the text comes from devices.
- **Alert rules take an administrator,** and a shared search, which has to stay shared while they use it.
  `PreviewAlertRule` runs the notifier's own code, so it shows what the rule will find.

**What it rules out.** Exports of everything at any size, and private alert rules.
