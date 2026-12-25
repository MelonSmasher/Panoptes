// Package e2e has the end-to-end tests: the whole stack as deploy/compose runs it, and a real
// eye on a small made-up network. tools/e2e/run.sh starts all of that from compose.yaml in
// here, and runs the tests in a container next to it.
//
// The tests share one installation, and build on each other in the order they're in.
package e2e
