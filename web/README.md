# The web UI

React and TypeScript, built by Vite into static files. The server that answers the API serves them
too: `docs/decisions/20261222-web-shell-serving-the-ui.md` says how. This is a guide for adding a
page that looks and works like the others.

```sh
VITE_SAMPLE=true pnpm dev   # made-up devices, no server. Any name and password sign in
pnpm typecheck
pnpm test
```

In the sample, `robin` is an editor, `kit` a viewer, `new` has an empty installation, `full` one
with many sites, long lists and names of 67 characters, and for `broken`, nothing answers. Anyone else is
an administrator. Look at a new page as all of them.

## Where things go

| | |
|---|---|
| `src/shell/` | The frame, routing, themes, `Notice`, the logo and the marks of eyes |
| `src/parts/` | What pages are made of |
| `src/text/` | Showing text that comes from devices |
| `src/pages/` | The pages, by area: `search`, `filters`, `map`, `trends`, `monitor`, `settings` |
| `src/gen/` | Generated from the protobuf. Never edited |

- **A page registers itself.** Put a `page.ts` with `definePage({ path, load })` anywhere under
  `src/pages`, and nothing else has to change. It gets a chunk of its own.
- **A part of the settings or of Monitor** is a line in `SettingsPage.tsx` or `MonitorPage.tsx`, which
  puts it into the menu beside the page or into the tabs.
- **A tab of the device page** is in `pages/search/device/DevicePage.tsx`.
- **Add the page to `src/test/access.test.tsx`.**

## Data

Each area has one interface, in `data/types.ts`. `data/server.ts` answers it from the API, and is
the only file that knows the protobuf messages. `data/sample/` answers it in memory. Pages use the
interface's own types, through a hook such as `useSettingsApi()` and the queries next to it.

- Write the sample along with the rest. It's what the tests and the screenshots run on. It uses
  only made-up names, and addresses from the documentation ranges.
- **The sample does what the server does,** also where that's inconvenient: what it refuses, leaves out,
  cuts off and calls new. A page that's only right with a kinder sample is wrong. The sample's query
  parser is held to the golden files of `internal/query` by `contract.test.ts`.
- A value of an enum that the page doesn't know comes from a newer server. Show something sensible.
  A table of an enum from `src/gen` is a `Partial<Record<…>>` with a fallback. Otherwise, whoever adds
  a value to the API breaks the web build.
- A list in the settings changes through `useChange`, which brings the page up to date afterwards.
- Hide what somebody's role can't do: `mayEdit` for viewers, and `role === "admin"` for the settings.
  The server is what refuses it, and its own words say why. Several things can be a failed precondition,
  such as a log that can't be written, so never put a guess in their place.

## Text from devices

Names, banners, certificates, titles, error messages and anything else from the network can be
hostile. React keeps it from becoming HTML, but not from hiding or reordering what's around it.

- **`<Untrusted text={…} />`** shows it. Control, invisible and bidirectional characters appear as
  escapes. `multiline` is for banners, and `marks` points out what a search found.
- **`visible(text)`** is for places that only take a string: titles, `aria-label`, `<option>`.
- **`<Pivot filter="vendor" value={…} />`** is a link that finds whatever shares the value, and
  escapes it. Use it for everything that can be searched for, and `Pivots` for several.
- Build queries with `termFor` and `searchPath` from `pages/search/query/build.ts`, never by hand.
- **`<QueryLink query={…}>`** is for a query that came from the server. Without one it's only text:
  an empty query finds every device, so a link to it is a wrong answer.
- If a link finds more than the number beside it says, as with devices that have left, say so.
- Never use a URL from a device as a link or an image, and never use `dangerouslySetInnerHTML`.
  `test/csp.test.ts` looks for that, and for a looser policy in `.env.production`.
- Give each page a test with a hostile name, as in `workers.test.tsx`.
- `test/hostile.test.tsx` opens every page in `test/pages.ts` with hostile text in every field, and fails
  if one is shown as it came. Put a new page on that list. If a text is the server's own, and nobody else can
  decide what it says, the field goes into `ownFields` in `test/hostile.ts`.

## What to say about what Panoptes knows

Somebody acts on these words at three in the morning. So they say what was seen, and never more. They're the
same on every page, in alerts and in the guides, and `test/access.test.tsx` looks for some of the others.

| What's known | Say | Don't say |
|---|---|---|
| A service gives a version that has a vulnerability | likely affected by CVE-… | has CVE-…, vulnerable |
| The same, but something speaks against it, such as a distribution that repairs old versions | may have CVE-…, possible | |
| Somebody has seen it in the last two hours | here now, seen 2 minutes ago | |
| It still counts as here, but nobody is looking any more (`notWatched`) | last seen at 1:40 PM, nobody has looked since 1:42 PM, because eye-lab is offline | here now |
| Eyes looked for it, and it wasn't there | not seen for 9 days; as a group, not seen lately | gone |
| Nobody looks for it any more | not seen for 9 days, nobody looks for it any more | gone |
| Nobody has seen it for so long that lists and the search leave it out | hidden, not seen for 4 months; when it turns up again, it's back with its history | gone, forgotten, left the inventory |
| It turned up in the last 24 hours, and not when its network was first looked at | new in 24 hours | new today |
| The vulnerability is in CISA's catalog | exploited elsewhere, with "likely affected" | exploited, being exploited: nobody has looked whether it was used here |
| A switch has it on a port with an access point | connected through ap-lobby, this can be Wi-Fi or a cable | on Wi-Fi, unless the access point itself has it on a radio |
| It went from one access point to another, any number of times | moved from ap-east to ap-lobby; moved between ap-east and ap-lobby 5 times, and ended up on ap-lobby | plugged in elsewhere |
| Somebody asks what would happen without a cable, and their gateway can't be reached over any other one that's known | as far as Panoptes knows, at least 12 devices would be cut off from gw-office | will go offline, are affected. "At least" goes if everything behind it is read and can be told |
| There's another way for them | spanning tree holds it in reserve, so it can take over; or whether it takes over depends on spanning tree, which isn't known here | stays online, redundant |
| Spanning tree blocks a cable, and it's the only known way of somebody | can't say whether they would be cut off, because traffic can go through it by now | a backup way, nothing goes through it |
| It isn't known how they reach their gateway now | this can't be said | 0, not affected, or leaving them out |

What only would be is hollow too, without red. A black bar that starts with "If you pull" stays in sight until it's
put back.

"Nothing" takes an answer from everybody who was asked. If one is missing, say which: "This may not be all", as on
the first page.

Whatever a device had when it was last seen is hollow, and in the past: "was open", "announced". And that it
isn't there is never hidden by something that's wrong with it. The words are in `pages/search/parts/presence.tsx`
and `pages/search/parts/affected.ts`.

## Components

| | |
|---|---|
| `Section`, `Part` | A page of an area with its heading, and a second list on it |
| `Entries`, `Entry` | A list, and one thing in it with its buttons |
| `Headline` | The heading of a page that's about how many there are |
| `SearchBar` | The search in the header of every page but the first |
| `Tabs`, `Menu` | The pages that belong together, across the window or beside the page |
| `Words` | One of a few, as words in a row. With more of them, it's a list |
| `Face` | A switch as it looks from the front |
| `usePanels` | Buttons that open a panel below them. `Section` and `Entry` have it built in |
| `Form` | Sends, shows that it's busy, and shows the server's objection. `danger` is for what can't be undone |
| `fields.tsx` | `TextField`, `CodeField`, `LinesField`, `SelectField`, `CheckField`, `Choice`, `Checks`, `NewSecretField` |
| `Mistake` | Thrown from `submit` for what the form can tell by itself, with the name of the field. It's shown there |
| `useDone` | Says at the top of the section what has just been done |
| `Table`, `FactList` | Facts in columns, and facts with names |
| `Log`, `LogRow` | Things that happened, by day |
| `Loaded` | Shows a query's data once it's there, or why it isn't |
| `Notice`, `ErrorNotice` | Fills a place that has nothing to show, and says what to do next |
| `CopyText` | A command, with a button that copies it |
| `Dialog` | Something large to look at, such as a picture. It's not for forms |
| `Ago`, `At` | How long ago something was, and an exact time |
| `TrendOf` | A small chart of a tracked search, for a tile or a list |
| `useCurrentInView` | For links in a row that scrolls on phones. Keeps the current one in sight |
| `words.ts` | `counted`, `duration`, `every`, `bytes`, `speed`, `list` |

- **Tables:** the first cell of a row is `<th scope="row">`. On phones a row becomes a block, so
  give a cell a `data-label` if it makes no sense without its column. Every column needs a name.
- **Forms:** there are no dialogs for them, but for the one question that the server can ask in the middle
  of anything: whether it's still the same person (`src/auth/Confirming.tsx`). It's around all calls, so
  pages do nothing about it. A call that the server asks for needs a line in `src/api/confirming.ts` with
  what can come of it. Whoever has no password here signs in at the provider again, in a window of its own
  that ends at `/confirmed` and tells the others through a `BroadcastChannel` (`src/auth/trips.ts`). A form is in a panel, its button says what it does ("Add the
  worker"), and Escape closes it. A secret is shown once and is kept in no cache.
- **Charts:** `pages/search/report/` has rankings, columns and a grid, and `pages/trends/` bars over
  time, one small chart for each value. Show the numbers in a table too. What's missing, incomplete or
  cut off has to look like it, and never like 0.
- **Lists that the server cut off** say how many are missing, also if that's all of them.
- **A link's name starts with the text that's seen.** Use `aria-label` for more of it within a
  sentence, because a space before hidden text is underlined. Anywhere else, hidden text needs a
  space before it, outside of the hidden element.
- **What a form deletes besides the obvious** is named before it's sent.

## Looks

Every look is a custom property in `src/styles/base.css`, for a light and a dark theme. The first
half says what there is to choose from (`--red`, `--size-title`, `--space-4`), and the second half
what it's for (`--look`, `--rule`, `--solid`). Parts and pages go by the second half wherever it has
something, so that a decision about the look is made in one place.

- **Black and white do the work. Red is for what's new or wrong,** and for the search and the logo. If
  something is red for any other reason, take it out. Say it in words too, and don't write in red: the
  block is red, and what's on it is white. What's urgent is a red line of a list, and what's only worth a
  look is black.
- **Solid is there. Hollow is gone, empty, or nobody knows.** That goes for ports, addresses, sockets,
  and days that weren't counted to their end.
- **Lines are 2 or 8 pixels.** `--thin` goes between things in a list, and `--thick` once on each page,
  under what it's about, or around the form that's open. There are no round corners, shadows,
  gradients or tinted panels.
- **A match has a red line** along its left side. **Where you are** is a white plate with black text in
  the header, and a thick line under a word elsewhere. **What the pointer is on** is underlined, and
  **what has the focus** has an outline of 3 pixels.
- **Kinds of values are told apart by type,** and not by color. Names are `.loud`, what machines read
  is `.mono`, and everything else is plain. `Pivot` knows which is which.
- **Everything starts at the left edge,** `--gutter` in. `.bleed` is for a block that goes from one edge
  of the window to the other.
- **More than three choices are a list,** unless they're single words. Numbers beside choices say how many
  there are of each.
- **Say it in a sentence** where a label and a value would be cryptic: "Offline, so it scans
  nothing". Write plainly, with contractions, and a capital letter only at the start.
- **Never an internal ID.** A device without a name goes by its address, then by its MAC address,
  and then it's "a device without a name", with the link. `called` in `words.ts` has the last of them.
- One filled button for each form. `.button--quiet` is for the others.
- The widths where something changes are 1360, 1200, 1000 and 700 pixels, written in `rem`. On a
  phone, everything that can be tapped is 44 pixels high.
- The Content Security Policy forbids inline scripts, `<style>` elements and anything from another
  origin. The `style` prop works. A library that injects styles doesn't.
- The query bar's editor is in a shadow root. Custom properties reach it, and stylesheets don't, so
  its rules are in `pages/search/query/editor.ts`.

## Accessibility

- `src/test/access.test.tsx` runs axe on every page. It can't see colors or sizes, so run axe in a
  real browser as well: WCAG 2.2 AA, both themes, a wide window and a phone.
- One `h1` for each page, in every state of it, and no level skipped below.
- Everything works with the keyboard, and the focus never gets lost when something disappears.
- What changes by itself is in a `role="status"`, and a failure in a `role="alert"`.
- Links and buttons are at least 24 pixels high, and 44 on a phone.
- Buttons that repeat in a list have what they're about in their name. `Entry` sees to that.

## Screenshots

Look at every new page before it's submitted. Tests don't notice an ugly one.

1. Build the sample: `VITE_SAMPLE=true pnpm exec vite build --outDir <somewhere>`.
2. Serve it so that an unknown path gets `index.html`.
3. Take pictures with headless Chromium at 1440 by 900, 1100 by 800 and 390 by 844, each in both
   themes. Before the page loads, set `localStorage["panoptes.theme"]` to `dark` or `light`,
   and `sessionStorage["panoptes.sample-session"]` to who's signed in. Wait for
   `document.fonts.ready`.
4. Have the script report console errors, violations of the Content Security Policy
   (`securitypolicyviolation`), and pages wider than the window. There should be none.

Look at the extremes too, as `full`, `new` and `broken`.

Then try the page against the real server. The sample can't tell whether the API agrees.

## Tests

Use what a person would: roles, names and text. `renderSettings`, `renderMonitor` and `renderSearch`
render the app at an address, with the sample and any calls that you replace. A name is often on a
page twice, in its heading and in the names of its buttons, so look for the heading.
