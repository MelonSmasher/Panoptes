// Package vmtest is for tests that need a real, disposable Linux kernel:
// nftables rulesets, veth pairs, Docker networks, IGMP/MLD. They change kernel
// network state, so they never run on a developer's or CI runner's own kernel.
// Tests like that can be in any package, and call RequireGuest first.
//
// The tests carry the "vm" build tag and run as root inside a throwaway
// virtme-ng VM booted by deploy/vm/run-test.sh:
//
//	CGO_ENABLED=0 go test -c -tags vm -o .ws/vmtest.test ./internal/vmtest
//	deploy/vm/run-test.sh .ws/vmtest.test
//
// Without the tag, the only test here is that RequireGuest refuses to run elsewhere.
package vmtest
