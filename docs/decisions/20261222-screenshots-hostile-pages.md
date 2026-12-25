# Pictures of pages that nobody trusts

**Context.** A worker takes pictures of the web pages that devices serve, and reads the text in them.
Any of those pages can be made by somebody who wants to break out of the browser, or to use it to
reach the rest of the network.

**Decision.**

- **The browser has a container of its own, without a network.** It shares one directory with the
  worker, read-only on its side, with two sockets in it. One brings it work, and the worker closes it
  for as long as a page can be alive: whatever gets out of one can't take the browser's place. The worker
  only opens it again once the browser has answered, or the page's time is surely up, and that also
  counts for a worker that has just started. The other socket is a proxy that's only there while somebody
  waits for the picture. A browser that loses its worker ends the page.
- **The worker decides what a page reaches.** Its proxy only connects to the device that the picture is
  of, and only to its ports with web pages. It never looks up a name. The names in the redirects that
  the scan has followed stand for that same device, and every other name goes nowhere. The number of
  connections and bytes is limited, both ways.
- **A page can read and not write.** Requests other than GET and HEAD are stopped in the browser. A frame
  or worker only starts once that's in place for it too, and is closed if it can't be. Without TLS, the
  proxy stops them as well, and writes every request anew, so that none can be hidden in another.
  WebSockets go to a proxy that doesn't exist.
- **Every picture gets a new Chromium,** and afterwards all its processes and files are gone.
- **Slow pages can't hold everything up.** A job opens at most twice as many pages as it may have
  pictures.
- **No sandbox, no picture.** Before it opens a page, the container's program looks at the process that
  will show it, and checks that it has its own user and network namespaces and its filters for system
  calls. The seccomp profile is narrower than Docker's own, except that it allows Chromium to make those
  namespaces.
- **We talk to Chromium over a pipe, with a small client of our own.** The usual libraries want a port
  that every page can try to reach, and do far more than the few calls that we need.
- **The text recognizer has another container, without a network too.** It gets one picture at a time as
  plain gray pixels, which the worker has decoded and written anew. Tesseract runs as a process of its
  own for each, with limits on its time and memory. A small shell sets them and then turns into
  Tesseract: a Go program can't, because its runtime is close to such a limit by itself. A reading that
  fails is tried once more, and then it's an error, and not a picture without words. Whatever else is
  running after it is ended before anyone gets the text. If nobody has waited for that, the next picture comes after a blank one, whose
  text shows that everything before it is gone.
- **What the browser returns is untrusted as well.** The worker decodes it and stores a new JPEG. The
  server decodes that again before it keeps it.
- **A worker can only upload what it was asked for.** Each job has up to three secrets, one for each
  picture. The database only has their hashes. The process that takes uploads has a directory for what
  has just arrived, and never sees the ones that are kept.
- **A picture has to be the one in the result.** A job can be done twice, with the same uploads. The hash
  in the result says which picture it's about, and a service gets no other.
- **A picture is only ever served as a JPEG,** to somebody who's signed in, with headers that stop a
  browser from taking it for anything else. A page of the web UI may only show the words in it as text.
- **There's one picture for each service.** A new one replaces it. If there's none this time, and it's
  still the same service, the old one stays.
- **The words in a picture stay with it.** The history of a service doesn't have them. A backup has those
  of the current pictures, though not the pictures.
- **The text and the hash aren't part of the banner,** so a clock on a page doesn't make a device look
  changed.
- **The label `login` is the only one so far.** A page has it if there's a field for a password in it, or
  the word in its picture.

**What it rules out.**

- Pages that need another host, such as for their scripts, look the way they do without it.
- Pages that work over WebSockets only show what they do without.
- VNC and RDP have no pictures. An open VNC shows somebody's live screen, and RDP would need a client
  for a protocol that's hard to make safe.
- Text that isn't in English, and small text on buttons, is often read wrong or not at all.
