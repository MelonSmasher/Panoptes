package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/enrich/technologies"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// Panoptes brings no logos of others: they're trademarks, and most companies don't allow it. Whoever runs an
// installation can put some into a folder, and answers for them. They're PNG files, called like what they're for:
//
//	macos.png      a key of classify's systems
//	ubiquiti.png   who made it, in small letters and digits, with a dash for anything else: raspberry-pi.png
//	openssh.png    a service's software, and what a web page is made with, by the same rule: asp-net.png
const (
	maxLogos     = 4096
	maxLogoBytes = 200_000
	maxLogoSide  = 512 // pixels
	// logoMemory is how much of them is kept at once. Any more are read again each time that somebody asks.
	logoMemory = 32 << 20
)

var logoFile = regexp.MustCompile(`^([a-z0-9]+(?:-[a-z0-9]+)*)\.png$`)

// logos are the pictures by name. Nil is fine, and has none. The folder is looked through once, and a picture is read
// when somebody needs it.
type logos struct {
	folder *os.Root // no link leads out of it
	names  map[string]bool
	log    *slog.Logger

	mu   sync.Mutex
	kept map[string]logo
	free int // bytes of logoMemory
}

type logo struct {
	png []byte
	tag string // changes with the picture
}

// readLogos looks through the folder. A picture that can't be used is left out, and the log says why: that's no reason
// not to start.
func readLogos(dir string, log *slog.Logger) (*logos, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	files, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	l := &logos{folder: root, names: map[string]bool{}, log: log, kept: map[string]logo{}, free: logoMemory}
	for _, f := range files {
		name := f.Name()
		if strings.HasPrefix(name, ".") || !strings.EqualFold(filepath.Ext(name), ".png") {
			continue // a text about where they're from, say
		}
		x := logoFile.FindStringSubmatch(name)
		if x == nil {
			log.Warn("a logo is left out", "file", name, "why", "its name can only have small letters, digits and dashes")
			continue
		}
		if len(l.names) == maxLogos {
			log.Warn("there are too many logos, so some are left out", "most", maxLogos)
			break
		}
		if err := checkLogo(root, name); err != nil {
			log.Warn("a logo is left out", "file", name, "why", err)
			continue
		}
		l.names[x[1]] = true
	}
	return l, nil
}

// checkLogo looks at a picture's size and its first few bytes only.
func checkLogo(root *os.Root, name string) error {
	f, err := openLogo(root, name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return checkSize(f)
}

// openLogo opens a file that isn't too large.
func openLogo(root *os.Root, name string) (*os.File, error) {
	// Before it's opened, because opening a pipe would wait for somebody to write to it.
	info, err := root.Stat(name)
	switch {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, errors.New("it isn't a file")
	case info.Size() > maxLogoBytes:
		return nil, fmt.Errorf("it's larger than %d kB", maxLogoBytes/1000)
	}
	return root.Open(name)
}

// checkSize looks how many pixels a picture has, because a few bytes can claim to be one that fills the memory.
func checkSize(r io.Reader) error {
	c, err := png.DecodeConfig(r)
	if err != nil {
		return fmt.Errorf("it isn't a PNG: %w", err)
	}
	if c.Width > maxLogoSide || c.Height > maxLogoSide {
		return fmt.Errorf("it has %d x %d pixels, and can have %d x %d at most", c.Width, c.Height, maxLogoSide, maxLogoSide)
	}
	return nil
}

// get returns a picture, or false if there's none by that name any more.
func (l *logos) get(name string) (logo, bool) {
	if l == nil || !l.names[name] {
		return logo{}, false
	}
	// One at a time: that's quick, and nobody can fill the memory by asking for all of them at once.
	l.mu.Lock()
	defer l.mu.Unlock()
	if x, ok := l.kept[name]; ok {
		return x, true
	}
	picture, err := readLogo(l.folder, name+".png")
	if err != nil {
		l.log.Warn("a logo can't be read", "file", name+".png", "why", err)
		return logo{}, false
	}
	sum := sha256.Sum256(picture)
	x := logo{picture, hex.EncodeToString(sum[:16])}
	if len(picture) <= l.free {
		l.kept[name] = x
		l.free -= len(picture)
	}
	return x, true
}

// readLogo reads a picture and writes it anew, so that nothing else in the file gets to a browser.
func readLogo(root *os.Root, name string) ([]byte, error) {
	f, err := openLogo(root, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxLogoBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxLogoBytes { // it has grown meanwhile
		return nil, fmt.Errorf("it's larger than %d kB", maxLogoBytes/1000)
	}
	if err := checkSize(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("it isn't a PNG: %w", err)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// knownFact is something about a device, in a result or on its page.
type knownFact interface {
	GetValue() string
	GetProbably() bool
	GetKey() string
}

// of returns the name of the logo for a device, or nothing. What's certain comes first. If that has none, it's the maker's or the system's
// that it probably is: a logo can't say "probably", but the words next to it do.
//
// Search hits carry no provenance. Even a maker and model that agree may come
// from the same announcement, so prefer the system's own logo when available.
func (l *logos) of(maker, _, system knownFact) string {
	if l == nil || len(l.names) == 0 {
		return ""
	}
	known := func(k knownFact) bool { return k.GetValue() != "" }
	sure := func(k knownFact) bool { return known(k) && !k.GetProbably() }
	by := ""
	if known(maker) {
		// A maker's name mustn't pick a system's logo, except Apple, whose logo is both its own and its family's.
		if name := logoName(maker.GetValue()); classify.SystemName(name) == "" || name == "apple" {
			by = name
		}
	}
	above := func() []string {
		if classify.IsProductLine(system.GetKey()) {
			return nil
		}
		return classify.SystemsAbove(system.GetKey())
	}
	var names []string
	if sure(system) {
		names = append(names, system.GetKey())
	}
	if sure(maker) {
		names = append(names, by)
	}
	if sure(system) {
		names = append(names, above()...)
	}
	// Who made it is told by its MAC address, mostly, and the system by less than that.
	names = append(names, by)
	if known(system) {
		names = append(append(names, system.GetKey()), above()...)
	}
	for _, name := range names {
		if name != "" && l.names[name] {
			return name
		}
	}
	return ""
}

var notInLogoNames = regexp.MustCompile(`[^a-z0-9]+`)

// logoName is what the logo of a maker, some software or a web technology is called: raspberry-pi for Raspberry Pi.
func logoName(of string) string {
	return strings.Trim(notInLogoNames.ReplaceAllString(strings.ToLower(of), "-"), "-")
}

// named returns the name of the logo for some software or a web technology, or nothing.
func (l *logos) named(what string) string {
	if l == nil {
		return ""
	}
	if name := logoName(what); l.names[name] {
		return name
	}
	return ""
}

// technologies are those that a service's page is made with. The index has their names and their kinds in two lists, so which belongs to which is by
// Panoptes' own list.
func (l *logos) technologies(s indexer.Service) []*apiv1.WebTechnology {
	if s.HTTP == nil {
		return nil
	}
	versions := map[string]string{}
	for _, v := range s.HTTP.Versions {
		whose := "" // "jQuery UI 1.13" is jQuery UI's, and not jQuery's
		for _, name := range s.HTTP.Components {
			if len(name) > len(whose) && strings.HasPrefix(v, name+" ") {
				whose = name
			}
		}
		if whose != "" {
			versions[whose] = v[len(whose)+1:]
		}
	}
	var out []*apiv1.WebTechnology
	for _, name := range s.HTTP.Components {
		kinds := technologies.Kinds(name)
		if len(kinds) == 0 && len(s.HTTP.Components) == 1 {
			kinds = s.HTTP.Categories
		}
		t := &apiv1.WebTechnology{Name: name, Logo: l.named(name), Version: versions[name]}
		if len(kinds) > 0 {
			t.Kind = kinds[0]
		}
		out = append(out, t)
	}
	return out
}

// logo serves one of them.
func (s *Server) logo(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	x, ok := s.cfg.Logos.get(r.PathValue("name"))
	if !ok {
		http.Error(w, "there's no such logo", http.StatusNotFound)
		return
	}
	h.Set("Content-Type", "image/png")
	// The browser may keep it, but has to ask whether it's still the same.
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", `"`+x.tag+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(x.png))
}
