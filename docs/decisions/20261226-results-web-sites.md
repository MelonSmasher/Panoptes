# A web server's sites are listed below its port

**Context.** A reverse proxy has many sites behind one address and port. Panoptes asked for one of them, and nobody found the others.

**Decision.** If more than one whole name leads to an address, the worker asks its web server for each of them, and `web_sites` keeps what it says.

- **Whose names:** the same as in [asking by name](20261226-enrichment-ask-by-name.md), and the sites that were there the last time. They have a list of their own in the job, because older workers would try every one of `names` on up to four ports.
- **Whom not:** the same as there. Machines, medical devices, whatever nobody has classified yet and ports that are only read get nothing.
- **Which port:** one for each address. That's 443, or else the first with TLS, or else the first.
- **What it costs:** one connection for each name, one after the other, after everything else. 32 names at most, with the made-up one, 5 seconds each, a minute for all of them. After three in a row that can't connect, the worker stops. Sites that are known begin with the one that nobody has asked for the longest, and names without a site at another place each time, both by turns. So a few that hang keep nobody out for good.
- **What's kept:** status, title, where it leads, when its certificate ends and whether that has the name. Not the page, no software, no picture.
- **What's no site:** a name that only gets what the address gets by itself. The search finds the device by it, but it isn't listed.
- **Names without a site:** a proxy with a certificate for all names answers each of them, mostly with an error. So the worker also asks for one name that nobody has: a long random word in the domain that most of the names are in. It's one of the 32, new each time, and only that web server hears it, never DNS. A name that gets the same error or redirect is no site: the same status, title, target and page, each without the name in it. In that domain, a certificate of its own says that the server does know it.
- **A page for everybody** says nothing: many servers have one of their sites for whoever they don't know. If the made-up name gets one, the rule doesn't apply.
- **What nobody can tell:** whether the server has no site for such a name, or that site's server is down. The page says so below the sites, for errors only. An error page with a time or a number of the request in it is different each time, so such a name stays a site.
- **Without a clear answer** for the made-up name in two tries, that scan only counts for names that get a page. Some proxies never get done with a name that they don't know.
- **Two scans:** every change between a site and a name takes two in a row. If the answer is the same as before, it's no news.
- **Forgotten:** a site is asked for as long as it answers. A name without one goes once nobody knows it any more. A port is asked by the name of a site first, so that what's known of it isn't an error.
- **The search:** `http.host:` finds a device by each of its names. So does a bare word that somebody searches for on the page, with its breakdown and exports. Alerts, automatic tags, tracked searches and the keys of scripts don't look there for a bare word: those are about devices, and nothing that's stored finds something else after an update. They can use `http.host:`.
- **Gone** is what got nothing in two scans in a row. It stays in the table for as long as the history does.
- **The news** are for the digest, never for an alert. The first look at an address is none, nor is a site that nobody had got to before. Of a server with 31 names or more, a name that turns up isn't told.

**What it doesn't do.** Nobody says which machine serves a site. If another device shows the same title and page hash on a port of its own, that's probably the one, and both are stored already.
