package contract

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Each extra item is valid on its own. Empty items would fail even without a limit.
func TestJobLimits(t *testing.T) {
	t.Parallel()
	upload := func(i int) *enrichv1.Upload { return &enrichv1.Upload{UploadId: fmt.Sprint(i), MaxBytes: 1} }
	for name, fill := range map[string]func(*enrichv1.Job){
		"targets": func(j *enrichv1.Job) {
			j.Targets = nil
			for i := range MaxTargets + 1 {
				j.Targets = append(j.Targets, &enrichv1.Target{Ip: ip(fmt.Sprintf("2001:db8::%x", i)), Generation: 1})
			}
		},
		"exclusions": func(j *enrichv1.Job) { j.Exclusions = slices.Repeat(j.Exclusions, MaxExclusions+1) },
		"uploads": func(j *enrichv1.Job) {
			for i := range MaxUploads + 1 {
				j.Uploads = append(j.Uploads, upload(i))
			}
		},
		"cameras": func(j *enrichv1.Job) {
			for i := range MaxScreens + 1 {
				j.Cameras = append(j.Cameras, &enrichv1.Camera{Port: uint32(i + 1), Upload: upload(i)})
			}
		},
		"questions": func(j *enrichv1.Job) {
			for i := range MaxQuestions + 1 {
				j.Questions = append(j.Questions, fmt.Sprint(i))
			}
		},
		"skipped ports": func(j *enrichv1.Job) {
			for i := range MaxQuestions + 1 {
				j.SkippedPorts = append(j.SkippedPorts, &enrichv1.SkippedPorts{Question: fmt.Sprint(i)})
			}
		},
		"services": func(j *enrichv1.Job) {
			for i := range MaxHeard + 1 {
				j.Heard = append(j.Heard, fmt.Sprintf("_s%04d._tcp", i))
			}
		},
		"addresses": func(j *enrichv1.Job) {
			j.KnownPorts = []*enrichv1.KnownPort{{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 80, At: slices.Repeat([][]byte{ip("192.0.2.1")}, MaxTargets+1)}}
		},
		"service name": func(j *enrichv1.Job) { j.Heard = []string{"_" + strings.Repeat("a", 63) + "._tcp"} },
		"stream path": func(j *enrichv1.Job) {
			j.Cameras = []*enrichv1.Camera{{Port: 554, Upload: upload(1), Path: "/" + strings.Repeat("x", 501)}}
		},
		"answers": func(j *enrichv1.Job) {
			j.Targets[0].InPlace = []*enrichv1.InPlace{{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 80, WorkerId: "w1", Answers: slices.Repeat([][]byte{Silent()}, maxAnswers+1)}}
		},
		"ports to compare": func(j *enrichv1.Job) {
			for i := range maxInPlace + 1 {
				j.Targets[0].InPlace = append(j.Targets[0].InPlace, &enrichv1.InPlace{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: uint32(i + 1)})
			}
		},
	} {
		j := job()
		fill(j)
		if err := CheckJob(j); err == nil {
			t.Errorf("accepted too many or too long: %s", name)
		}
	}
}

func TestResultLimits(t *testing.T) {
	t.Parallel()
	for name, fill := range map[string]func(*enrichv1.Result){
		"targets": func(r *enrichv1.Result) {
			r.Targets = nil
			for i := range MaxTargets + 1 {
				x := result().Targets[0]
				x.Ip = ip(fmt.Sprintf("2001:db8::%x", i))
				r.Targets = append(r.Targets, x)
			}
		},
		"screens": func(r *enrichv1.Result) {
			for i := range MaxScreens + 1 {
				r.Targets[0].Screens = append(r.Targets[0].Screens, &enrichv1.ScreenLook{Port: uint32(5900 + i), Outcome: enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, LookedAt: timestamppb.New(noon)})
			}
		},
		"cameras": func(r *enrichv1.Result) {
			for i := range MaxScreens + 1 {
				r.Targets[0].Cameras = append(r.Targets[0].Cameras, &enrichv1.CameraLook{Port: uint32(554 + i), Outcome: enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN, LookedAt: timestamppb.New(noon)})
			}
		},
	} {
		r := result()
		fill(r)
		if err := CheckResult(r); err == nil {
			t.Errorf("accepted too many or too long: %s", name)
		}
	}
}
