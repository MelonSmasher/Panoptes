// GitHub Pages answers every address that it has no file for with 404.html, and that's the demo, so that an address in it can be
// opened and loaded again. This goes first there, and sends whoever isn't in the demo to the page that says so.
if (!location.pathname.startsWith("/Panoptes/demo/")) location.replace("/Panoptes/missing.html");
