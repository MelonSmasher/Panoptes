//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// ended is the last result of a job's first run, which found nothing and has begun these looks.
func (w *world) ended(j *enrichv1.Job, part uint32, outcome enrichv1.JobOutcome, looks *enrichv1.Looks) *contract.Result {
	r := w.found(j, 0, outcome, nil, nil, nil)
	r.Targets, r.Part, r.RunId, r.Delivery, r.Looks = nil, part, j.GetJobId(), 1, looks
	return r
}

// A job only uses up the day's look if its worker has begun it, or could have.
func TestIntegrationALookThatNeverBegan(t *testing.T) {
	t.Parallel()
	const (
		cut     = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
		refused = enrichv1.JobOutcome_JOB_OUTCOME_REFUSED
	)
	none := &enrichv1.Looks{}
	split := func(w gallery) {
		w.device("part")
		w.exec(`UPDATE bindings SET device_id = 'part' WHERE device_id = 'nas'`)
		if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return Parted(ctx, tx, "acme", "nas", "part", nil)
		}); err != nil {
			w.t.Fatal(err)
		}
	}
	skip := func(w gallery, r *contract.Result) {
		if err := w.r.skip(w.t.Context(), r, w.now); err != nil {
			w.t.Fatal(err)
		}
	}
	another := func(r *contract.Result, delivery uint32) *contract.Result {
		r.RunId, r.Delivery = db.NewID(), delivery
		return r
	}
	for _, camera := range []bool{false, true} {
		for name, tt := range map[string]struct {
			// begun is what a worker says that has begun the look.
			do   func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks)
			ask  string // the device that's asked for next, if it isn't the same
			want bool   // the next job may look
		}{
			"it's still under way": {do: func(gallery, *enrichv1.Job, *enrichv1.Looks) {}},
			"cancelled before the look": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				w.cancel("nas")
				w.apply(w.ended(j, 0, cut, none))
			}, want: true},
			"cancelled after it": {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) {
				w.cancel("nas")
				w.apply(w.ended(j, 0, cut, begun))
			}},
			"cancelled, and the worker hasn't said yet that it's over": {do: func(w gallery, _ *enrichv1.Job, _ *enrichv1.Looks) { w.cancel("nas") }},
			"refused":             {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(w.ended(j, 0, refused, none)) }, want: true},
			"cut short before it": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(w.ended(j, 0, cut, none)) }, want: true},
			"cut short after it":  {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) { w.apply(w.ended(j, 0, cut, begun)) }},
			"nobody hears of it":  {do: func(w gallery, _ *enrichv1.Job, _ *enrichv1.Looks) { w.step(5 * time.Hour) }},
			"an older worker":     {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(w.ended(j, 0, cut, nil)) }},
			"a part never arrives": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				w.apply(w.ended(j, 1, cut, none))
				w.step(5 * time.Hour)
			}},
			"the last part comes first": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				w.apply(w.ended(j, 1, cut, none))
				w.apply(w.ended(j, 0, 0, nil))
			}, want: true},
			"the last part comes first, after a look": {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) {
				w.apply(w.ended(j, 1, cut, begun))
				w.apply(w.ended(j, 0, 0, nil))
			}},
			"a part can't be used": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				skip(w, w.ended(j, 0, 0, nil))
				w.apply(w.ended(j, 1, cut, none))
			}},
			// The first worker may only be cut off, and still looks.
			"a second worker ends it": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(another(w.ended(j, 0, cut, none), 2)) }},
			"a second worker ends it, and then the first": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				w.apply(another(w.ended(j, 0, cut, none), 2))
				w.apply(w.ended(j, 0, cut, none))
			}, want: true},
			"the bus had it twice": {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) {
				w.apply(w.ended(j, 0, cut, begun))
				w.apply(another(w.ended(j, 0, cut, none), 1))
			}},
			// Its message didn't say how often the bus had given it out, so the first worker may still be at it.
			"nobody knows which worker ended it": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(another(w.ended(j, 0, cut, none), 0)) }},
			"such a worker has looked": {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) {
				w.apply(another(w.ended(j, 0, cut, begun), 0))
				w.apply(w.ended(j, 0, cut, none))
			}},
			// What a job says of its whole block has a run of its own, and says nothing about looks.
			"its block can't be used": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				r := another(w.ended(j, 0, cut, nil), 1)
				r.Block = true
				skip(w, r)
				w.want("the block's run", `SELECT is_block::text, spoiled::text FROM enrichment_runs`, "true true")
				w.step(5 * time.Hour)
			}},
			"its block can't be used, but the rest can": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				r := another(w.ended(j, 0, cut, nil), 1)
				r.Block = true
				skip(w, r)
				w.apply(w.ended(j, 0, cut, none))
			}, want: true},
			// Such a server doesn't know the columns.
			"an older server hears the end": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) {
				w.exec(`INSERT INTO enrichment_runs (org_id, job_id, run_id, parts, expected, outcome, worker_id, ended_at, delivery) VALUES ('acme', $1, 'run', '{0}', 1, 2, 'w1', $2, 1)`, j.GetJobId(), w.now)
			}},
			"split off before it": {do: func(w gallery, j *enrichv1.Job, _ *enrichv1.Looks) { w.apply(w.ended(j, 0, cut, none)); split(w) }, ask: "part", want: true},
			"split off after it":  {do: func(w gallery, j *enrichv1.Job, begun *enrichv1.Looks) { w.apply(w.ended(j, 0, cut, begun)); split(w) }, ask: "part"},
		} {
			what := "a screen, "
			if camera {
				what = "a camera, "
			}
			t.Run(what+name, func(t *testing.T) {
				t.Parallel()
				w, begun, may := lookable(t, camera)
				j := w.ask("nas", "lan")
				if !may(j) {
					t.Fatal("the first job may not look")
				}
				w.exec(`DELETE FROM enrichment_runs`) // of the jobs before
				w.step(time.Minute)
				tt.do(w, j, begun)
				w.step(time.Minute)
				device := "nas"
				if tt.ask != "" {
					device = tt.ask
				}
				if got := may(w.ask(device, "lan")); got != tt.want {
					t.Errorf("the next one may look: %v, want %v", got, tt.want)
				}
			})
		}
	}
}

// lookable is a gallery whose device has a screen or a camera that may be looked at, and that nobody has looked at yet.
func lookable(t *testing.T, camera bool) (w gallery, begun *enrichv1.Looks, may func(*enrichv1.Job) bool) {
	if camera {
		w = newGallery(t)
		w.r.cfg.Cameras = true
		w.apply(w.found(w.ask("nas", "lan"), 0, complete, cameraOpen, nil, nil))
		w.step(day)
		w.allowCamera(true, "nas")
		return w, &enrichv1.Looks{Cameras: []uint32{554}}, func(j *enrichv1.Job) bool { return len(j.GetCameras()) == 1 }
	}
	w = withVNC(t)
	w.allowScreens(true, "nas")
	return w, &enrichv1.Looks{Screens: []uint32{5900}}, func(j *enrichv1.Job) bool { return len(j.GetScreens()) == 1 }
}
