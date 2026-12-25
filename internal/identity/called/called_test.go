package called_test

import (
	"regexp"
	"strings"
	"testing"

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
