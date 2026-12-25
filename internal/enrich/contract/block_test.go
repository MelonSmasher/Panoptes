package contract

import (
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestWhatABlocksResultCanSay(t *testing.T) {
	t.Parallel()
	ip := []byte{198, 51, 100, 10}
	job := &enrichv1.Job{JobId: "j", DeviceId: "d", Targets: []*enrichv1.Target{{Ip: ip, Generation: 1}}, Block: &enrichv1.Block{Number: 1, StartPort: 1000, EndPort: 1999}}
	for name, tt := range map[string]struct {
		change func(*enrichv1.Result)
		ok     bool
	}{
		"nothing":                      {func(*enrichv1.Result) {}, true},
		"its address":                  {func(r *enrichv1.Result) { r.BlockIp = ip }, true},
		"another one":                  {func(r *enrichv1.Result) { r.BlockIp = []byte{198, 51, 100, 11} }, false},
		"no address":                   {func(r *enrichv1.Result) { r.BlockIp = []byte{1} }, false},
		"ended by a port":              {func(r *enrichv1.Result) { r.BlockEndedByPort = 1217 }, true},
		"ended by a port outside":      {func(r *enrichv1.Result) { r.BlockEndedByPort = 502 }, false},
		"tried without a sign of life": {func(r *enrichv1.Result) { r.BlockTriedTo = 1249 }, true},
		"tried outside":                {func(r *enrichv1.Result) { r.BlockTriedTo = 2000 }, false},
		"tried and covered":            {func(r *enrichv1.Result) { r.BlockTriedTo, r.BlockCoveredTo = 1499, 1249 }, false},
	} {
		r := &enrichv1.Result{JobId: "j", DeviceId: "d", Block: true, BlockNumber: 1}
		tt.change(r)
		err := CheckResult(r)
		if err == nil {
			err = CheckAnswers(job, r)
		}
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
