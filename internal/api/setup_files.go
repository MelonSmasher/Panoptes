package api

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/tools/dhcp"
	"github.com/melonsmasher/panoptes/tools/nps"
	senders "github.com/melonsmasher/panoptes/tools/shared"
)

// setupFiles are scripts that somebody runs on a server of their own, so that it reports to this installation. They're part of
// the program, so they always fit it.
type setupFiles struct {
	files []fs.ReadDirFS
	// path is where they send to.
	path string
}

// setups are the scripts by the name of their folder in the zip. It must not be Panoptes-NPS in any spelling: that's where the
// installer puts them, and somebody may unpack the zip right beside it.
var setups = map[string]setupFiles{
	"panoptes-leases":  {[]fs.ReadDirFS{dhcp.Files, senders.Files}, strings.TrimPrefix(leasesPattern, "POST ")},
	"panoptes-signins": {[]fs.ReadDirFS{nps.Files, senders.Files}, strings.TrimPrefix(networkPostPattern, "POST ")}, //nolint:misspell // a file name
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9.]+`)

// setupName is what a zip is called. With the version in it, a browser doesn't call a newer one "(1)", and the command that
// unpacks it can't take an older one that's still there. The page makes the same name, see signInZip in SignInServers.tsx.
func (s *Server) setupName(folder string) string {
	return folder + "-" + notInName.ReplaceAllString(cmp.Or(s.cfg.Version, "dev"), "-") + ".zip"
}

// addressFile is next to the scripts and has the address that they send to. The key is never in there.
const addressFile = "address.txt"

// rootFile is next to them if this installation has an authority of its own, which Windows doesn't know. Only the script trusts it.
const rootFile = "root.cer"

// setupZip serves the scripts together with the address of this installation, so that the installer only asks for the key.
func (s *Server) setupZip(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	folder := ""
	for name := range setups {
		if s.setupName(name) == r.PathValue("name") {
			folder = name
		}
	}
	if folder == "" {
		http.Error(w, "this version has no such file; load the page again", http.StatusNotFound)
		return
	}
	scripts := setups[folder]
	address, err := s.ownAddress(r.Host, scripts.path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var b bytes.Buffer
	if err := scripts.pack(&b, folder, address, s.ownRoot(address), s.now()); err != nil {
		s.answerProblem(r.Context(), w, "setup", "the scripts can't be packed", err)
		return
	}
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="`+s.setupName(folder)+`"`)
	h.Set("Content-Length", strconv.Itoa(b.Len()))
	_, _ = b.WriteTo(w) // whoever is gone doesn't need it any more
}

// ownAddress is where scripts reach this installation: under PANOPTES_PUBLIC_URL, or else under the name that the browser asked
// for. An address that only this host can reach is of no use to others. Somebody will send a key there. So it's never taken
// from anything that a link can carry.
func (s *Server) ownAddress(asked, path string) (string, error) {
	host := asked
	if public, err := url.Parse(s.cfg.ReturnURL); err == nil {
		if ip, err := netip.ParseAddr(public.Hostname()); public.Hostname() != "localhost" && (err != nil || !ip.Unmap().IsLoopback()) {
			host = cmp.Or(public.Host, asked)
		}
	}
	address := (&url.URL{Scheme: "https", Host: host, Path: path}).String()
	if again, err := url.Parse(address); err != nil || host == "" || again.Host != host || again.Path != path || again.User != nil {
		return "", errors.New("set PANOPTES_PUBLIC_URL on the host: Panoptes doesn't know its own address")
	}
	return address, nil
}

// ownRoot is the certificate of this installation's own authority, if that's who vouches for the address. If there's a proxy in
// front, that one shows a certificate of its own, and nobody here knows which.
func (s *Server) ownRoot(address string) []byte {
	at, err := url.Parse(address)
	if err != nil || s.cfg.CA == nil || s.cfg.Certificate == nil || len(s.cfg.Proxies) > 0 {
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.cfg.CA)
	if _, err := s.cfg.Certificate.Verify(x509.VerifyOptions{Roots: roots, DNSName: at.Hostname(), CurrentTime: s.now()}); err != nil {
		return nil
	}
	return s.cfg.CA.Raw
}

// pack writes the zip. Without a root, there's no file for it.
func (f setupFiles) pack(to io.Writer, folder, address string, root []byte, now time.Time) error {
	z := zip.NewWriter(to)
	add := func(name string, content []byte) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: folder + "/" + name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		_, err = w.Write(content)
		return err
	}
	if err := add("", nil); err != nil { // the folder itself
		return err
	}
	for _, files := range f.files {
		entries, err := files.ReadDir(".")
		if err != nil {
			return err
		}
		for _, entry := range entries {
			content, err := fs.ReadFile(files, entry.Name())
			if err != nil {
				return err
			}
			if err := add(entry.Name(), content); err != nil {
				return err
			}
		}
	}
	if err := add(addressFile, []byte(address+"\r\n")); err != nil {
		return err
	}
	if root != nil {
		if err := add(rootFile, root); err != nil {
			return err
		}
	}
	return z.Close()
}
