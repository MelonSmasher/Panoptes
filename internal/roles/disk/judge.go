// Package disk watches the disks that Panoptes keeps its data on, and has people told long before
// one is full. By then it would be too late: an alert needs the database too.
package disk

import (
	"math"
	"time"
)

// What can be on a disk. A disk goes by the first of these that's on it.
const (
	Database = "database" // Postgres
	Messages = "messages" // NATS
	Pictures = "pictures" // screenshots
	Search   = "search"   // OpenSearch
)

// History is the part of the database that only grows with time. The others are called like the disk
// that they're on.
const History = "history"

// Sample is what one disk was like at a time.
type Sample struct {
	At          time.Time
	Holds       []string
	Total, Free int64
	// Parts are the sizes of the parts of Panoptes on it, as far as they're known.
	Parts map[string]int64
}

// Level is how much of a hurry there is.
type Level int

// The levels. The database has them as numbers.
const (
	Fine Level = iota
	Notice
	Urgent
)

const (
	// Below these shares of the disk, or with fewer days left, there's a Notice, or it's Urgent.
	noticeShare, urgentShare = 0.20, 0.10
	noticeDays, urgentDays   = 14, 3
	// It's only over when there's clearly more than that again. Otherwise, a disk that's just at
	// the edge would be news every hour.
	overShare, overDays = 0.22, 16

	// paceOver is how far back the pace goes, and paceLeast what it takes to have one: the first
	// hours of an installation say nothing about its later ones.
	paceOver, paceLeast = 72 * time.Hour, 24 * time.Hour

	// forever is more days than anybody cares about.
	forever = 10_000
)

// Forecast is what the samples of one disk come to.
type Forecast struct {
	Now   Sample
	Level Level
	// Days is how long the space lasts. It's infinite if it doesn't get less, or if it's too early
	// to tell.
	Days float64
	// Fastest is the part that grew the most, and by how much a day. Empty if none did.
	Fastest string
	PerDay  int64
}

// Judge looks at the samples of a disk, which are in the order of time. There has to be one.
// `told` is what people already know.
func Judge(samples []Sample, told Level) Forecast {
	now := samples[len(samples)-1]
	f := Forecast{Now: now, Days: math.Inf(1)}
	recent := samples
	for len(recent) > 1 && (now.At.Sub(recent[0].At) > paceOver || recent[0].Total != now.Total) {
		recent = recent[1:] // a disk of another size was another disk
	}
	if now.At.Sub(recent[0].At) >= paceLeast {
		if pace := perDay(recent, func(s Sample) (int64, bool) { return s.Free, true }); pace < 0 && float64(now.Free)/-pace < forever {
			f.Days = float64(now.Free) / -pace
		}
		for part := range now.Parts {
			pace := perDay(recent, func(s Sample) (int64, bool) { v, ok := s.Parts[part]; return v, ok })
			if n := int64(pace); n > f.PerDay || n == f.PerDay && n > 0 && part < f.Fastest {
				f.Fastest, f.PerDay = part, n
			}
		}
	}
	share := float64(now.Free) / float64(max(now.Total, 1))
	switch {
	case share < urgentShare || f.Days < urgentDays:
		f.Level = Urgent
	case share < noticeShare || f.Days < noticeDays:
		f.Level = Notice
	case told > Fine && (share < overShare || f.Days < overDays):
		f.Level = Notice
	}
	return f
}

// perDay is by how much a value changes in a day: the slope of the line that fits it best, so that
// one odd hour doesn't matter much. Samples that don't have the value are left out.
func perDay(samples []Sample, value func(Sample) (int64, bool)) float64 {
	var n, sumX, sumY, sumXX, sumXY float64
	for _, s := range samples {
		v, ok := value(s)
		if !ok {
			continue
		}
		x, y := s.At.Sub(samples[0].At).Hours()/24, float64(v)
		n, sumX, sumY, sumXX, sumXY = n+1, sumX+x, sumY+y, sumXX+x*x, sumXY+x*y
	}
	d := n*sumXX - sumX*sumX
	if n < 2 || d <= 0 {
		return 0
	}
	return (n*sumXY - sumX*sumY) / d
}
