package called_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

// Names that devices of a kind have in common, and names that say which one it is.
var (
	generic = []string{
		"iPhone", "iphone-2", "iPhone (3)", "iPhone-15-Pro-Max", "iPad", "iPad-Air", "iPad-Pro-2", "MacBook-Pro", "MacBook Air", "Mac-mini", "Mac", "iMac", "Apple-TV", "Watch", "AppleWatch",
		"android", "android-0123456789abcdef", "Android_2", "Galaxy-S24", "Galaxy-S24-Ultra", "Samsung-Galaxy-S10e", "Galaxy-Tab-A8", "Galaxy A54 5G", "SM-S921B", "SAMSUNG-SM-G991U",
		"Pixel-8", "Pixel-8a", "Pixel-7-Pro", "Google-Pixel-9", "Redmi-Note-12-Pro", "OnePlus-9-Pro", "HUAWEI_P30_lite", "moto-g-power-2022", "Nokia-7-2",
		"telefon", "Téléphone", "teléfono", "Handy", "Laptop", "ordinateur", "PC", "pc-2", "Notebook", "电脑", "スマートフォン", "Ноутбук", "tablet", "tablette",
		"localhost", "unknown", "raspberrypi", "raspberrypi-3", "ubuntu", "Chromecast", "XBOX", "PS5",
	}
	telling = []string{
		"DESKTOP-4F7K2QX", "LAPTOP-9QX2R5TT", "Annas-iPhone", "iPhone-von-Anna", "iPhone de Juan", "Annas-MacBook-Pro", "Galaxy-S24-von-Anna", "galaxy-cluster-north", "pixelserver",
		"nas", "printer", "router", "kitchen", "pc-0417", "pc-buchhaltung", "laptop-anna", "ESP_91BC3F", "webcam", "machine", "macaroni", "phonebook", "core-1", "vivo-reception", "ubuntu-build",
		"host-7", "pc-12", "laptop-01", "tablet 15", "", "iphonexyz", "tablets", "windows-server",
	}
)

func TestPattern(t *testing.T) {
	t.Parallel()
	is := regexp.MustCompile(called.Reads())
	for _, name := range generic {
		if !is.MatchString(name) {
			t.Errorf("%q isn't generic", name)
		}
	}
	for _, name := range telling {
		if is.MatchString(name) {
			t.Errorf("%q is generic", name)
		}
	}
	if strings.ContainsAny(called.Pattern, "'") {
		t.Error("the pattern would end the text that it's in")
	}
}

// Postgres puts the sources of names in order as well, in several queries, and so does the search index. One that's missing there would come
// last, without an error.
func TestEveryOrderHasAllSources(t *testing.T) {
	t.Parallel()
	order := regexp.MustCompile(`(?:ARRAY\[|\[\]string\{)(['"]user['"], ['"][^\]}]*rdns['"])[\]}]`)
	found := 0
	if err := filepath.WalkDir("../../", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range order.FindAllSubmatch(text, -1) {
			found++
			has := strings.Split(strings.NewReplacer("'", "", `"`, "").Replace(string(m[1])), ", ")
			// These two are what a device says of itself over SNMP, and what its settings say. The engine doesn't know them.
			has = slices.DeleteFunc(has, func(s string) bool { return s == "settings" || s == "snmp" })
			var want []string
			for _, s := range identity.NameSources() {
				want = append(want, string(s))
			}
			if !slices.Equal(has, want) {
				t.Errorf("%s has the order %v, and the engine's is %v", path, has, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if found < 4 {
		t.Errorf("found only %d orders", found)
	}
}
