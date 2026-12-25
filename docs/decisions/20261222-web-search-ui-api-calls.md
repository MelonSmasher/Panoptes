# The calls the search and device pages need

**Context.** The pages ask for everything through one TypeScript interface, `SearchApi` in
`web/src/pages/search/data/types.ts`. `server.ts` next to it answers from `SearchService` and
`DeviceService` in `panoptes.api.v1`, and is the only file that knows their messages. `sample/`
answers with made-up devices. The interface says what each field means; this is what isn't
obvious from it.

**Decision.**

| Call | Takes | Returns |
|---|---|---|
| `filters` | | The registry's filters for the current phase, in its order: name, aliases, what each is about, type, doc, example, fixed values, and whether it can be compared or counted |
| `parse` | query | The normalized query, its alternatives, errors and warnings |
| `count` | query, facets with sizes | The parsed query, the number of devices, the facets |
| `search` | the same, page, page size | The same, one page of devices, the last page that can be asked for, and the device to open when the query was only an address |
| `device` | ID | The device, with every address it has held and who reported each fact |
| `document` | ID | Its document in the index |
| `timeline` | ID, cursor | A page of changes from the history tables, newest first |
| `update` | ID, any of name, tags, notes, known | The device as it is now |

- **A query with mistakes isn't a failed call.** `search` and `count` return the parsed query with
  its errors, and no devices. The page shows them next to the query, with one round trip.
- **Offsets are in UTF-16 units,** in errors, warnings and matches. `query.Span.UTF16` converts.
- **Matches in a service's `data` are ranges, never marked-up text.** `hostindex.Match` has them in
  its own form, and the API converts them.
- **Order in a result.** The addresses and services that matched come first, each with a flag.
  The server sends a few services and says how many there are in all.
- **Implied terms are flagged** (`Term.Default`). The page says "seen in the last 30 days" because
  of that flag, and offers to include older devices.
- **Facet values are what a query takes.** The page writes the filter around them itself, with the
  rules of `query.Field.With`. A site is its name.
- **An address in the query bar.** When the query is nothing but an address and exactly one device
  holds it, `search` names the device and the page opens it. Open holders come first, then
  last-known ones, as `hostindex.Holders` does.
- **Editing.** An empty name goes back to the reported one. Tags are replaced as a whole list.
  The answer has to show the edit at once, so `device` reads Postgres, not the index.
- **Merged devices.** `device` accepts the old ID and returns the device under its current one. The
  page then corrects its address. An unknown ID fails with `not_found`.
- **Text from devices goes out as it was received,** in ordinary string fields. The page does the
  escaping. Bytes that aren't valid UTF-8 have to be replaced first, because protobuf strings
  can't hold them.
- **Suggestions** for a filter's values come from `count` with an empty query and one facet of up to
  100 values, so that has to be fast.

**What it rules out.** Marked-up highlights, and errors that only reach the page as a failed call.
