package devices

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/classify"
)

func TestCallsItself(t *testing.T) {
	t.Parallel()
	const says = "SMB 3.1.1\ncomputer: FILES\ndomain: EXAMPLE\ndns name: Files.example.test.\ndns domain: example.test\nversion: 10.0.14393"
	for name, tt := range map[string]struct {
		service classify.Service
		want    int
	}{
		"smb":            {classify.Service{Protocol: "smb", OS: "Windows 10.0.14393", Text: says}, 1},
		"rdp":            {classify.Service{Protocol: "rdp", OS: "Windows 10.0.14393", Text: says}, 1},
		"a web page":     {classify.Service{Protocol: "http", OS: "Windows 10.0.14393", Text: says}, 0}, // anybody can write that there
		"behind a proxy": {classify.Service{Protocol: "rdp", OS: "Windows 10.0.14393", Text: says, Behind: true}, 0},
		"no build":       {classify.Service{Protocol: "rdp", Text: says}, 0}, // the worker has its doubts
		"a short name":   {classify.Service{Protocol: "smb", OS: "Windows 10.0.14393", Text: "computer: FILES\ndns name: files\n"}, 0},
		"no name":        {classify.Service{Protocol: "smb", OS: "Windows 10.0.14393", Text: "computer: FILES"}, 0},
	} {
		got := callsItself([]classify.Service{tt.service})
		if len(got) != tt.want || len(got) == 1 && got[0] != (computer{"files.example.test", 14393}) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
