package gearworld

import (
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// Which device was found is decided by the server's own function.
func init() {
	server.Who = func(f Found, all []KnownGear, now time.Time) (Verdict, string) {
		of := func(x Reading) hardware.Answer {
			return hardware.Answer{Facts: x.Facts, Own: x.Own, Engine: x.Engine, Boots: x.Boots, Started: x.Started}
		}
		is := hardware.Found{Answer: of(f.Reading), Read: f.Read, Others: f.Others, Before: f.Before, Looked: f.Looked}
		is.At = f.At
		var known []hardware.Known
		for _, k := range all {
			x := hardware.Known{ID: k.ID, Answer: of(k.Reading), Signed: k.Signed, Read: k.Read, Failed: k.Failed, Silent: k.Silent, Displaced: k.Displaced}
			x.At = k.At
			known = append(known, x)
		}
		place, who, _ := hardware.Who(is, known, now)
		return map[hardware.Place]Verdict{
			hardware.Waiting: WaitsStill, hardware.New: IsNew, hardware.Moved: HasMoved, hardware.AlsoAt: IsAlsoAt, hardware.Doubtful: IsDoubtful, hardware.OutOfService: IsDoubtful,
		}[place], who
	}
}
