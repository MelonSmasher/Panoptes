# A page for the API

**Context.** Whoever writes a program for Panoptes had to read a guide, make a key in one of two places in the settings, and try things out with curl.

**Decision.** The page `/api-calls`, for administrators, has both kinds of key in one list, and every call that a program can make, to fill in and send.

- **One table in Go says what there is:** `internal/api/programs.go`, with each call's address, parameters, answer and errors. The routes, `GET /api/v1/openapi.json`
  and the page come from it. The fields of an answer are read from the structs that are sent, so the file can't say anything else. A test holds real answers against it.
- **The file is for anybody,** also without a key. It's the same for every installation, and doesn't say which version one is.
- **Nothing changes for the keys:** not what they may do, their limits, or their logs.

## Trying a call without a key

`ProgramService.TryCall` takes the name of a call and its parameters, makes the request itself, and runs the same code as for a program.

- **The addresses themselves take a key and nothing else.** A session is worth nothing there, so a link or a picture on another site can't make anybody's browser ask.
  TryCall is protected like every other call of the pages: only a page of the same origin can make it.
- **It sees what a key would,** with the ticks that somebody sets on the page. That it's an administrator who asks is only in the context of the request, under a type
  that nothing outside the package has. No key is made for it.
- **It has a key's limits,** for each administrator, and takes a place among the few searches and exports that scripts can make at once.
- **It's in the same logs,** with `user:` and their ID in place of a key's. The row is only written if they're still an administrator then, and nothing leaves without it.
  An export is in the log of changes too, and counts with those of the search page.
- **A file stops after 64 kB.** The page only shows its beginning.

**What it rules out.** A page like Swagger UI, which would send requests from the browser with a key in it. A key that's typed into a page is in more places than it should be.
