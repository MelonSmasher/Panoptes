// Package pagetest plays through what takes both sides: the app as it runs in a browser, on a real server with a real
// database. The page's own tests have sample data, which does what somebody thought that the server does, and the server's
// tests don't know what a page makes of its answers. It's a package of its own so that a change to a page only runs this
// again, and none of the API's other tests.
package pagetest
