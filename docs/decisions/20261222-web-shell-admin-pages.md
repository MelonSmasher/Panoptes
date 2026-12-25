# How the settings and the Monitor pages are put together

**Context.** Later phases add settings (credentials, profiles, workers, alert rules) and events.
They should look and work like what's there, and stay out of the way of searching.

**Decision.**

- **An area has parts.** `/settings` and `/monitor` each list their parts in one place
  (`SettingsPage.tsx`, `MonitorPage.tsx`), and `parts/Area.tsx` shows the way between them. Only
  administrators get the parts that take one. The server decides that, and the pages only avoid
  asking for what it would refuse.
- **Alert channels are under Monitor,** next to what goes through them, and not under Settings.
- **A list, and panels in it.** `parts/Section.tsx` has the page, its list and its entries. Each
  button of an entry opens a panel below it, with a form. There are no dialogs, so nothing has to
  hold the focus: Escape closes the panel, and the focus goes back to the button.
- **What can't be undone takes a second step,** which starts out on "Cancel".
- **Entries say what they do in sentences.** Names of sites, eyes, address spaces and networks
  are links to a search for them, in the colors that queries have.
- **The server's objections are shown as they are** if they're about what was typed. So its
  messages have to say what to do, for the person who asked.
- **A secret is shown once.** It's in the state of the panel that shows it, and in no cache. A
  secret that people type in never comes back, so a form for it starts out empty, and leaving it
  empty keeps the old one.
- **Data comes through one interface per area,** as in the search pages: `SettingsApi` and
  `MonitorApi`, each with a file that asks the server and a sample in memory. In a sample build,
  signing in as "new" shows an installation that has nothing yet.
- **The first steps are on the home page,** as long as there's no device. They follow from what
  the installation has, so they can be left and taken up again: a site, an eye, a range. An eye
  comes before the range because a range belongs to one.

**What it rules out.**

- Settings that only work from one browser, or that depend on having been through the first steps.
- Showing a token or a key again. The page offers to make another.
