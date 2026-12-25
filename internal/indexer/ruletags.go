package indexer

import "github.com/melonsmasher/panoptes/internal/results/databases"

// The tags that Panoptes gives a device by itself.
const (
	// TagSelfSigned is for a certificate that the service signed itself.
	TagSelfSigned = "self-signed"
	// TagCertExpiring is for a certificate that's about to run out. It comes on the same day as the
	// alert, and goes when there's a better one, or when it has run out: then it's TagCertExpired.
	TagCertExpiring = "cert-expiring"
	TagCertExpired  = "cert-expired"
	// TagDatabase is for any database, whether it wants a login or not.
	TagDatabase = "database"
)

// ruleTags returns the tags that a device has because of what workers found on it. It gets all of
// its services, even those that don't fit in its document.
func ruleTags(services []Service) []string {
	var tags []string
	for _, s := range services {
		if s.Source != "active" {
			continue
		}
		if databases.Kind(s.Protocol, s.Product) != "" {
			tags = append(tags, TagDatabase)
		}
		if s.SSL == nil || s.SSL.Cert == nil {
			continue
		}
		c := s.SSL.Cert
		if c.SelfSigned {
			tags = append(tags, TagSelfSigned)
		}
		switch {
		case c.Expired:
			tags = append(tags, TagCertExpired)
		case c.Expiring:
			tags = append(tags, TagCertExpiring)
		}
	}
	return sorted(tags)
}
