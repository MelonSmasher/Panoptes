package api

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func pngOf(t *testing.T, side int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	img.Set(0, 0, color.NRGBA{R: 200, A: 128})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadLogos(t *testing.T) {
	t.Parallel()
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "secret.png")
	good := pngOf(t, 16)
	for name, content := range map[string][]byte{
		outside:                              good,
		filepath.Join(dir, "macos.png"):      append(slices.Clone(good), "<script>something behind the picture</script>"...),
		filepath.Join(dir, "large.png"):      pngOf(t, maxLogoSide+1),
		filepath.Join(dir, "heavy.png"):      append(slices.Clone(good), make([]byte, maxLogoBytes)...),
		filepath.Join(dir, "vector.png"):     []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`),
		filepath.Join(dir, "Big Name.png"):   good,
		filepath.Join(dir, "where-from.txt"): []byte("a note"),
		filepath.Join(dir, ".hidden.png"):    good,
	} {
		if err := os.WriteFile(name, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.png")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.png"), 0o700); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	got, err := readLogos(dir, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if names := slices.Sorted(maps.Keys(got.names)); !slices.Equal(names, []string{"macos"}) {
		t.Errorf("read %q, and only macos is fine", names)
	}
	if x, ok := got.get("macos"); !ok || bytes.Contains(x.png, []byte("script")) {
		t.Error("what was behind the picture is still there")
	}
	for _, name := range []string{"large", "heavy", "vector", "Big Name", "link", "folder"} {
		if !strings.Contains(log.String(), name+".png") {
			t.Errorf("the log doesn't say why %s.png is left out", name)
		}
	}
	for _, name := range []string{"where-from", ".hidden"} {
		if strings.Contains(log.String(), name) {
			t.Errorf("the log complains about %s", name)
		}
	}
	if _, err := readLogos(filepath.Join(dir, "nothing"), slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a folder that isn't there is no problem")
	}
}

// However many there are, only so much is kept of them. All of them can be had, and one that's gone meanwhile can't.
func TestLogosInMemory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"one", "two", "gone"} {
		if err := os.WriteFile(filepath.Join(dir, name+".png"), pngOf(t, 16), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := readLogos(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	l.free = len(pngOf(t, 16)) + 1
	for range 2 {
		for _, name := range []string{"one", "two"} {
			if x, ok := l.get(name); !ok || !bytes.Equal(x.png, pngOf(t, 16)) || x.tag == "" {
				t.Errorf("%s: %t, %d bytes, tag %q", name, ok, len(x.png), x.tag)
			}
		}
	}
	if len(l.kept) != 1 {
		t.Errorf("%d are kept, and there's only room for one", len(l.kept))
	}
	if err := os.Remove(filepath.Join(dir, "gone.png")); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.get("gone"); ok {
		t.Error("one that's gone is still there")
	}
	if _, ok := l.get("three"); ok {
		t.Error("one that never was is there")
	}
	if _, ok := (*logos)(nil).get("one"); ok {
		t.Error("there's one without a folder")
	}
}

func TestWhichLogo(t *testing.T) {
	t.Parallel()
	fact := func(value, key string) *apiv1.HitFact { return &apiv1.HitFact{Value: value, Key: key} }
	probably := func(f *apiv1.HitFact) *apiv1.HitFact { f.Probably = true; return f }
	folder := func(names ...string) *logos {
		l := &logos{names: map[string]bool{}}
		for _, n := range names {
			l.names[n] = true
		}
		return l
	}
	for name, tc := range map[string]struct {
		have                 *logos
		maker, model, system *apiv1.HitFact
		want                 string
	}{
		"no folder":                                             {nil, fact("Apple", ""), nil, fact("macOS", "macos"), ""},
		"nothing is known":                                      {folder("apple"), nil, nil, nil, ""},
		"the system before the maker":                           {folder("apple", "macos"), fact("Apple", ""), nil, fact("macOS", "macos"), "macos"},
		"the maker, without the system's":                       {folder("apple"), fact("Apple", ""), nil, fact("tvOS", "tvos"), "apple"},
		"the family, without either":                            {folder("linux"), nil, nil, fact("Debian", "debian"), "linux"},
		"the family before a claimed maker":                     {folder("linux", "ubiquiti"), fact("Ubiquiti", ""), nil, fact("Linux", "linux"), "linux"},
		"a switch isn't what it's built on":                     {folder("linux"), fact("Ubiquiti", ""), nil, fact("UniFi", "unifi"), ""},
		"matching Apple claims on Windows":                      {folder("apple", "windows"), fact("Apple", ""), fact("Apple", ""), fact("Windows", "windows"), "windows"},
		"matching Cisco claims on Debian":                       {folder("cisco", "debian"), fact("Cisco", ""), fact("Cisco", ""), fact("Debian", "debian"), "debian"},
		"a claimed board on Debian":                             {folder("debian", "raspberry-pi"), fact("Raspberry Pi", ""), fact("Raspberry Pi", ""), fact("Debian", "debian"), "debian"},
		"who probably made it":                                  {folder("hp"), probably(fact("HP", "")), nil, nil, "hp"},
		"who probably made it before what it probably runs":     {folder("windows", "lenovo"), probably(fact("Lenovo", "")), nil, probably(fact("Windows", "windows")), "lenovo"},
		"what it probably runs":                                 {folder("windows"), probably(fact("Lenovo", "")), nil, probably(fact("Windows", "windows")), "windows"},
		"the family of what it probably runs":                   {folder("linux"), nil, nil, probably(fact("Debian", "debian")), "linux"},
		"what's certain before who probably made it":            {folder("lenovo", "linux"), probably(fact("Lenovo", "")), nil, fact("Debian", "debian"), "linux"},
		"who probably made it can't pick a system's either":     {folder("linux"), probably(fact("Linux", "")), nil, nil, ""},
		"the maker if only that's certain":                      {folder("debian", "raspberry-pi"), fact("Raspberry Pi", ""), nil, probably(fact("Debian", "debian")), "raspberry-pi"},
		"it says two things":                                    {folder("windows", "macos"), nil, nil, &apiv1.HitFact{Several: []string{"macOS", "Windows"}}, ""},
		"a maker can't pick a system's logo":                    {folder("macos", "windows", "linux"), fact("macOS", ""), nil, nil, ""},
		"a maker can't beat the real system with another's":     {folder("macos", "linux"), fact("macOS", ""), fact("macOS", ""), fact("Linux", "linux"), "linux"},
		"Apple's own logo still works without a certain system": {folder("apple"), fact("Apple", ""), nil, probably(fact("iOS or iPadOS", "ios-or-ipados")), "apple"},
	} {
		if got := tc.have.of(tc.maker, tc.model, tc.system); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if got := logoName("  AVM GmbH & Co. "); got != "avm-gmbh-co" {
		t.Errorf("a maker's logo is called %q", got)
	}
	have := folder("asp-net", "vue-js", "openssh", "apache-httpd")
	for name, want := range map[string]string{"ASP.NET": "asp-net", "Vue.js": "vue-js", "OpenSSH": "openssh", "Apache httpd": "apache-httpd", "Apache": "", "Dropbear sshd": "", "../openssh": "openssh", "": "", "...": ""} {
		if got := have.named(want); want != "" && got != want {
			t.Errorf("the logo %s isn't found by its own name: %q", want, got)
		}
		if got := have.named(name); got != want {
			t.Errorf("the logo of %q is %q, want %q", name, got, want)
		}
		if got := (*logos)(nil).named(name); got != "" {
			t.Errorf("without a folder, %q has the logo %q", name, got)
		}
	}
}

func TestWebTechnologiesHaveTheirKind(t *testing.T) {
	t.Parallel()
	l := &logos{names: map[string]bool{"jquery": true}}
	page := func(names, kinds []string) indexer.Service {
		return indexer.Service{HTTP: &indexer.HTTP{Components: names, Categories: kinds}}
	}
	with := func(s indexer.Service, versions ...string) indexer.Service { s.HTTP.Versions = versions; return s }
	for what, tt := range map[string]struct {
		s    indexer.Service
		want string
	}{
		"no web page":                 {indexer.Service{}, ""},
		"nothing":                     {page(nil, nil), ""},
		"two":                         {page([]string{"PHP", "jQuery"}, []string{"JavaScript libraries", "Programming languages"}), "PHP: Programming languages, ; jQuery: JavaScript libraries, jquery"},
		"one of a list that's gone":   {page([]string{"Oldie"}, []string{"Games"}), "Oldie: Games, "},
		"nobody can tell which it is": {page([]string{"Oldie", "PHP"}, []string{"Games", "Programming languages"}), "Oldie: , ; PHP: Programming languages, "},
		"versions":                    {with(page([]string{"jQuery", "jQuery UI", "PHP", "Nobody Knows This"}, nil), "jQuery 3.6.0", "jQuery UI 1.13.2", "Nobody Knows This 1.2", "Something 7"), "jQuery 3.6.0: JavaScript libraries, jquery; jQuery UI 1.13.2: JavaScript libraries, ; PHP: Programming languages, ; Nobody Knows This 1.2: , "},
	} {
		var got []string
		for _, x := range l.technologies(tt.s) {
			got = append(got, strings.TrimSpace(x.GetName()+" "+x.GetVersion())+": "+x.GetKind()+", "+x.GetLogo())
		}
		if strings.Join(got, "; ") != tt.want {
			t.Errorf("%s: %q, want %q", what, strings.Join(got, "; "), tt.want)
		}
	}
}

func FuzzLogoPNG(f *testing.F) {
	img := image.NewNRGBA(image.Rect(0, 0, 16, 16))
	var valid bytes.Buffer
	_ = png.Encode(&valid, img)
	f.Add(valid.Bytes())
	big := image.NewNRGBA(image.Rect(0, 0, maxLogoSide+1, 1))
	var oversized bytes.Buffer
	_ = png.Encode(&oversized, big)
	f.Add(oversized.Bytes())
	f.Add([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))
	f.Add([]byte("\x89PNG\r\n\x1a\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > maxLogoBytes {
			return
		}
		err1 := checkSize(bytes.NewReader(raw))
		err2 := checkSize(bytes.NewReader(raw))
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic checkSize: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		c, err := png.DecodeConfig(bytes.NewReader(raw))
		if err != nil || c.Width > maxLogoSide || c.Height > maxLogoSide {
			t.Fatalf("checkSize passed invalid dimensions: %+v, %v", c, err)
		}
		decoded, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := png.Encode(&out, decoded); err != nil {
			t.Fatalf("re-encode failed: %v", err)
		}
		if err := checkSize(bytes.NewReader(out.Bytes())); err != nil {
			t.Fatalf("re-encoded logo failed checkSize: %v", err)
		}
	})
}
