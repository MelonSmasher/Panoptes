# A minus before parentheses is about the whole device

**Context.** `-product:nginx` finds devices without nginx. With `port:80` added, it finds devices with something else than
nginx on port 80, which can have nginx on another port. That's what somebody wants who writes both. But a click on a number
beside the results adds a filter too, and then found devices that weren't in the list before.

**Decision.**

- **`-(product:nginx) port:80`** finds devices with something on port 80 and no nginx at all. A minus before parentheses is
  about the device as a whole, whatever else the query says. A minus before a single filter means what it did.
- **Several filters in there are about one thing.** `-(product:nginx port:443)` leaves out devices with nginx on port 443. Of
  several with OR between them, none may be there. Filters that aren't about the same thing are a mistake, and the message says
  to give each a minus of its own.
- **A click writes the parentheses.** The server says what to add filters to (`ParsedQuery.to_narrow`), so the page has no
  rules of its own. Whatever else somebody typed stays as it was.

Parentheses after a minus were a mistake until now. So no stored query has them, and none has another meaning now.

**What isn't covered.** Next to a filter on services, `-vuln.kev:true` is about that service's vulnerabilities. A click on
another vulnerability can still find more devices there than its number says, because nothing says "none on this service".
