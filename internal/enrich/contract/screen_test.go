package contract

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestScreens(t *testing.T) {
	t.Parallel()
	place := func(port uint32, id string) *enrichv1.Screen {
		return &enrichv1.Screen{Port: port, Upload: &enrichv1.Upload{UploadId: id, Secret: "x", MaxBytes: 100}}
	}
	with := func(screens ...*enrichv1.Screen) *enrichv1.Job {
		j := job()
		j.Uploads, j.Screens = []*enrichv1.Upload{{UploadId: "page", Secret: "x", MaxBytes: 100}}, screens
		return j
	}
	if err := CheckJob(with(place(5900, "a"), place(5901, "b"))); err != nil {
		t.Error(err)
	}
	for what, j := range map[string]*enrichv1.Job{
		"no upload": with(&enrichv1.Screen{Port: 5900}), "no port": with(place(0, "a")), "a port twice": with(place(5900, "a"), place(5900, "b")),
		"an upload twice": with(place(5900, "a"), place(5901, "a")), "a web page's upload": with(place(5900, "page")), "no such port": with(place(65536, "a")),
		"too many": with(place(1, "a"), place(2, "b"), place(3, "c"), place(4, "d"), place(5, "e")),
	} {
		if err := CheckJob(j); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}

	look := func(change func(*enrichv1.ScreenLook)) *enrichv1.Result {
		r := result()
		l := &enrichv1.ScreenLook{Port: 5900, Outcome: enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, Reason: "busy", LookedAt: timestamppb.New(noon)}
		change(l)
		r.Targets[0].Screens = []*enrichv1.ScreenLook{l}
		return r
	}
	good := look(func(*enrichv1.ScreenLook) {})
	if err := CheckResult(good); err != nil {
		t.Error(err)
	}
	for what, change := range map[string]func(*enrichv1.ScreenLook){
		"no port": func(l *enrichv1.ScreenLook) { l.Port = 0 }, "no outcome": func(l *enrichv1.ScreenLook) { l.Outcome = 0 },
		"no time": func(l *enrichv1.ScreenLook) { l.LookedAt = nil }, "a long reason": func(l *enrichv1.ScreenLook) { l.Reason = strings.Repeat("x", MaxReason+1) },
		"a reason with colors": func(l *enrichv1.ScreenLook) { l.Reason = "\x1b[31m" }, "an endless screen": func(l *enrichv1.ScreenLook) { l.Width = 1 << 20 },
	} {
		if err := CheckResult(look(change)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	twice := look(func(*enrichv1.ScreenLook) {})
	twice.Targets[0].Screens = append(twice.Targets[0].Screens, twice.Targets[0].Screens[0])
	if err := CheckResult(twice); !errors.Is(err, ErrMalformed) {
		t.Errorf("the same screen twice: %v", err)
	}

	// Only what somebody has allowed, and each picture only for its own port.
	if err := CheckAnswers(with(place(5901, "a")), good); !errors.Is(err, ErrMalformed) {
		t.Errorf("a screen that nobody has allowed: %v", err)
	}
	if err := CheckAnswers(with(place(5900, "a")), good); err != nil {
		t.Error(err)
	}
	r := result()
	r.Targets[0].Services[0].Screenshot = &enrichv1.Screenshot{UploadId: "a", TakenAt: timestamppb.New(noon)}
	port := r.Targets[0].Services[0].GetPort()
	if err := CheckAnswers(with(place(port+1, "a")), r); !errors.Is(err, ErrMalformed) {
		t.Errorf("a page's picture in the place of a screen: %v", err)
	}
	j := with(place(port, "a"))
	if err := CheckAnswers(j, result()); err != nil {
		t.Fatal("older worker", err)
	}
	s := r.Targets[0].Services[0]
	reject := func(why string) {
		t.Helper()
		if !errors.Is(CheckAnswers(j, r), ErrMalformed) {
			t.Error(why)
		}
	}
	reject("wrong protocol")
	s.Protocol = "vnc"
	reject("no look")
	r.Targets[0].Screens = []*enrichv1.ScreenLook{{Port: port, Outcome: enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD}}
	reject("password")
	r.Targets[0].Screens[0].Outcome = enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN
	s.Screenshot.UploadId = "page"
	reject("ordinary upload on a screen")
	s.Screenshot.UploadId = "a"
	if err := CheckAnswers(j, r); err != nil {
		t.Error(err)
	}
	j.Cameras = []*enrichv1.Camera{{Port: port, Upload: j.Screens[0].Upload}}
	j.Screens, r.Targets[0].Screens = nil, nil
	reject("camera upload on a screen")
	s.Protocol = "rtsp"
	r.Targets[0].Cameras = []*enrichv1.CameraLook{{Port: port, Outcome: enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN}}
	reject("login")
	r.Targets[0].Cameras[0].Outcome = enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN
	s.Screenshot.OcrText = "unexpected"
	reject("camera text")
	s.Screenshot.OcrText = ""
	if err := CheckAnswers(j, r); err != nil {
		t.Error(err)
	}
}

func TestSamePortDifferentPictureKinds(t *testing.T) {
	t.Parallel()
	j := job()
	j.Screens = []*enrichv1.Screen{{Port: 5900, Upload: &enrichv1.Upload{UploadId: "a", Secret: "x", MaxBytes: 100}}}
	j.Cameras = []*enrichv1.Camera{{Port: 5900, Path: "/", Upload: &enrichv1.Upload{UploadId: "b", Secret: "x", MaxBytes: 100}}}
	if err := CheckJob(j); err != nil {
		t.Fatal(err)
	}
	j.Cameras[0].Upload = j.Screens[0].Upload
	if !errors.Is(CheckJob(j), ErrMalformed) {
		t.Error("an upload shared between kinds")
	}
}
