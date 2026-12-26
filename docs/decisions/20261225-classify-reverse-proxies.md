# Reverse proxies are a fact and no type

**Context.** People want to see which device answers for others, and with what. The same signs say when a page, a version or a
vulnerability isn't the device's own.

**Decision.** `internal/classify/proxies` knows the signs. It keeps two questions apart.

- **"This port passes on what something else answers"** is about a port, and there are three levels:
  - **It can:** nginx, Caddy, Envoy and the like. Mostly it's just a web server. What a device says about its maker and model through one is "probably".
  - **It probably does:** Envoy's header. VMware has Envoy in front of the pages of vCenter and ESXi, so the page still counts for the type and the system.
  - **It surely does:** a certificate or a header that only a proxy leaves. Then the page and the software say nothing about the device. Its
    vulnerabilities are only possible ones, with a word about why. People still hear once if attackers use one, because nobody else may have seen it.
- **"This device is a reverse proxy"** is a fact beside its maker, model and system. A port that surely passes on is enough, and so is a page of the
  proxy's own.
  - **It's no type:** a server with HAProxy on it stays a server. Its page was once a rule for load balancers, and never fitted.
  - **nginx, Apache and Envoy don't count,** because many products have one in front of their own pages. Caddy, Traefik, Varnish and Kong do, wherever they show.
  - **Traefik without its made-up certificate** shows on two ports together: a redirect to HTTPS that has nothing but its name on the page, and the answer of a
    program in Go to a name that it doesn't know. Another program could do both, so it's "probably Traefik".
  - **Caddy's own error page** (502, 503 or 504, without a page) is "probably". Its own PHP gives the same if that's stopped, and so does a site that
    somebody has closed for a while.
  - **Caddy that redirects to HTTPS, and has nothing on port 443 for whoever names no site,** is "probably" too. That only counts if none of
    the names that Panoptes knows got an answer.
  - **People can correct it,** also to "no".
  - **`reverse_proxy:` finds the probable ones as well,** like `virtual:`.
- **Each sign has an answer of the real program in `testdata`,** except for the certificate of Kubernetes' ingress, which is from its source code. One
  that nobody has recorded isn't there: F5, NetScaler, and IIS with ARR.

**What it doesn't know.**

- HAProxy leaves no sign in what it passes on, and neither does Traefik without TLS, or with a certificate of its owner's. Vulnerabilities behind
  those look like the proxy's.
- nginx as a reverse proxy looks like any other web server. The same goes for Apache.
- HAProxy's 503 page can be the only sign. The fact can disappear as soon as the service recovers.
- nginx or HAProxy can pass on the headers of Varnish or Kong. Those names can belong to a program farther along the chain.
- A proxy on the machine that Panoptes runs on isn't scanned.
- A device can send such a header itself. It can also say that it's another version.
