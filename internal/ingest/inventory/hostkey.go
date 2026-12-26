package inventory

// HostKey is the SQL for the fingerprint of the SSH host key that the service s of active_services has shown, or NULL. It's in the
// text that package probe writes down, on a line of its own. A server only has a say in the first line of that, so it can't
// pretend to have another one's key. There's an index for exactly this expression, with protocol = 'ssh'.
func HostKey(s string) string {
	return `substring(` + s + `.data FROM '(?n)^Fingerprint: (SHA256:[0-9A-Za-z+/=]+)$')`
}
