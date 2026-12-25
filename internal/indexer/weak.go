package indexer

import (
	"regexp"
	"slices"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// The outdated algorithms of SSH are those that OpenSSH has taken out, or no longer offers by itself: they build on
// SHA-1 signatures, MD5, keys of 1024 bits, or ciphers that somebody in between can work on. HMAC with SHA-1 isn't one
// of them, because its weakness is in what signatures need.
var (
	weakKex = regexp.MustCompile(`^(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|rsa1024-sha1|gss-(group1|group14|gex)-sha1-.*)$`)
	// An RSA key can be used with newer signatures as well, and then the name is another one.
	weakHostKey = regexp.MustCompile(`^(ssh-dss|ssh-rsa)(-cert-v0[01]@openssh\.com)?$`)
	weakCipher  = regexp.MustCompile(`^(none|arcfour(128|256)?|(3des|des|blowfish|cast128|idea|serpent(128|192|256)?|twofish(128|192|256)?|aes(128|192|256)|rijndael(128|192|256)?)-cbc(@.*|-ssh1)?)$`)
	weakMAC     = regexp.MustCompile(`^(none|hmac-md5(-96)?|hmac-sha1-96|hmac-ripemd(160)?(@openssh\.com)?)(-etm@openssh\.com)?$`)
)

// weakIn returns the outdated algorithms that a server offers.
func weakIn(s *enrichv1.Ssh) []string {
	var out []string
	for _, l := range []struct {
		offered []string
		weak    *regexp.Regexp
	}{{s.GetKexAlgorithms(), weakKex}, {s.GetHostKeyAlgorithms(), weakHostKey}, {s.GetCiphers(), weakCipher}, {s.GetMacs(), weakMAC}} {
		for _, a := range l.offered {
			if l.weak.MatchString(a) {
				out = append(out, a)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
