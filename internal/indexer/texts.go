package indexer

import (
	"reflect"
	"slices"
	"strings"
	"time"
)

// A device decides what its services say, and can say it on 256 ports of each of its addresses. All of it
// would be a document of hundreds of megabytes, which OpenSearch doesn't take, and which takes more memory
// than there is. So a device could keep itself out of every search, and everybody else's changes too.
const (
	// maxTexts is how much text the services in a document have, in bytes. It's enough for 250 pages.
	maxTexts = 4 << 20
	// maxPictureTexts is how much text from pictures there is on top of that.
	maxPictureTexts = 1 << 20
	// maxFound is how much of what workers have found is loaded of one device, in bytes. A service over
	// that is there, with its port and what it is.
	maxFound = 32 << 20
)

// fitTexts leaves out what the services say, as far as it's too much, and reports whether it did. Those
// that say little keep it. The others get equal shares, and lose what's needed least for finding them first.
//
// Vulnerabilities and what's in pictures don't count. Not everybody may know about them, and what's left of the rest
// would tell.
func fitTexts(services []Service, most int) (cut bool) {
	sizes := make([]int, len(services))
	total := 0
	for i := range services {
		sizes[i] = saidBy(services[i])
		total += sizes[i]
	}
	if total <= most {
		return false
	}
	share, left := 0, most
	for i, size := range slices.Sorted(slices.Values(sizes)) {
		if share = left / (len(sizes) - i); size > share {
			break
		}
		left -= size
	}
	for i := range services {
		for step := 0; sizes[i] > share && step < len(shorter); step++ {
			shorter[step](&services[i])
			sizes[i] = saidBy(services[i])
		}
	}
	return true
}

// saidBy counts the bytes that a service says itself.
func saidBy(s Service) int {
	s.Vulns, s.Screenshot = nil, nil
	return textIn(reflect.ValueOf(s))
}

// fitPictures leaves out what's in pictures, as far as it's too much, and reports whether it did.
func fitPictures(services []Service, most int) (cut bool) {
	for i := range services {
		shot := services[i].Screenshot
		if shot == nil || shot.Text == "" {
			continue
		}
		if len(shot.Text) > most {
			without := *shot // the other one belongs to whoever has loaded the device
			without.Text = ""
			services[i].Screenshot, cut = &without, true
			continue
		}
		most -= len(shot.Text)
	}
	return cut
}

// textIn counts the bytes of all texts in a value.
func textIn(v reflect.Value) (n int) {
	switch v.Kind() {
	case reflect.String:
		return v.Len()
	case reflect.Pointer:
		if !v.IsNil() {
			return textIn(v.Elem())
		}
	case reflect.Slice:
		for i := range v.Len() {
			n += textIn(v.Index(i))
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return 0 // the names in its time zone aren't the service's
		}
		for i := range v.NumField() {
			n += textIn(v.Field(i))
		}
	}
	return n
}

// shorter are the steps that make a service say less. What it points to belongs to whoever has loaded the
// device, so each step replaces that.
var shorter = []func(*Service){
	func(s *Service) {
		s.changeHTTP(func(h *HTTP) { h.HTML = "" })
	},
	func(s *Service) {
		s.changeCertificate(func(c *Certificate) { c.Extensions = nil })
		if s.SSL != nil {
			ssl := *s.SSL
			ssl.Text = ""
			s.SSL = &ssl
		}
	},
	func(s *Service) {
		s.changeHTTP(func(h *HTTP) { h.Redirects, h.Components, h.Versions, h.Categories = nil, nil, nil, nil })
	},
	func(s *Service) {
		s.changeCertificate(func(c *Certificate) { c.Subject.Names = c.Subject.Names[:min(len(c.Subject.Names), 3)] })
	},
	func(s *Service) {
		if len(s.Data) > 1<<10 {
			s.Data = strings.Clone(strings.ToValidUTF8(s.Data[:1<<10], ""))
		}
	},
	func(s *Service) {
		*s = Service{
			Port: s.Port, Transport: s.Transport, Protocol: s.Protocol, Source: s.Source, IP: s.IP, SpaceID: s.SpaceID, Product: s.Product, Version: s.Version,
			Hash: s.Hash, Access: s.Access, HasSSL: s.HasSSL, HasScreenshot: s.HasScreenshot, Vulns: s.Vulns, Unchecked: s.Unchecked, Screenshot: s.Screenshot, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen,
		}
	},
}

func (s *Service) changeHTTP(change func(*HTTP)) {
	if s.HTTP != nil {
		h := *s.HTTP
		change(&h)
		s.HTTP = &h
	}
}

func (s *Service) changeCertificate(change func(*Certificate)) {
	if s.SSL != nil && s.SSL.Cert != nil {
		ssl, cert := *s.SSL, *s.SSL.Cert
		change(&cert)
		ssl.Cert = &cert
		s.SSL = &ssl
	}
}
