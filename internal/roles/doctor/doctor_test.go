package doctor

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/roles/disk"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

var now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func before(d time.Duration) *time.Time { t := now.Add(-d); return &t }

func text(s string) *string { return &s }

// expect checks a finding's level, and that it says what somebody needs to know. Whatever isn't
// good has to say what to do.
func expect(t *testing.T, name string, got Finding, level Level, says string) {
	t.Helper()
	if got.Level != level || !strings.Contains(got.Says, says) {
		t.Errorf("%s: %s %s: %s; want %s, and %q in it", name, got.Level, got.About, got.Says, level, says)
	}
	if (got.Do == "") != (got.Level == Good) || got.About == "" {
		t.Errorf("%s: what to do about it is %q", name, got.Do)
	}
}

func TestOutbox(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		w     waiting
		level Level
		says  string
	}{
		"empty":     {waiting{}, Good, "0 messages"},
		"busy":      {waiting{Messages: 500, Oldest: before(3 * time.Second)}, Good, "500 messages"},
		"stuck":     {waiting{Messages: 7, Oldest: before(3 * time.Hour)}, Problem, "7 messages wait for NATS, the oldest for 3 hours"},
		"turned in": {waiting{Messages: 7, Failing: 2, Oldest: before(5 * time.Minute), LastError: text("maximum bytes exceeded")}, Problem, "refuses 2 of them: maximum bytes exceeded"},
		"its disk was full": {
			waiting{Messages: 7, Failing: 7, Oldest: before(5 * time.Minute), LastError: text(jetstream.ErrAsyncPublishTimeout.Error())},
			Problem, "It's like that after its disk was full, until it's restarted",
		},
		"its limit": {
			waiting{Messages: 7, Failing: 7, Oldest: before(5 * time.Minute), LastError: text("nats: API error: code=503 err_code=10023 description=insufficient resources")},
			Problem, "its own limit, max_file_store",
		},
	} {
		expect(t, name, tt.w.judge(now), tt.level, tt.says)
	}
}

func TestDisk(t *testing.T) {
	t.Parallel()
	const gb = 1 << 30
	sample := func(free int64) disk.Sample {
		return disk.Sample{At: now, Holds: []string{"database", "messages"}, Total: 100 * gb, Free: free}
	}
	look := func(free int64) Finding { return judgeDisk(disk.Judge([]disk.Sample{sample(free)}, disk.Fine)) }
	expect(t, "half full", look(50*gb), Good, "the one with database, messages is 50% full, with 50 GB free")
	expect(t, "filling up", look(12*gb), Warning, "88% full")
	expect(t, "nearly full", look(2*gb), Problem, "98% full")
	expect(t, "full", look(gb/2), Problem, "NATS stores nothing more once it's full")
	pictures := disk.Judge([]disk.Sample{{At: now, Holds: []string{"pictures"}, Total: 100 * gb, Free: gb / 2}}, disk.Fine)
	if got := judgeDisk(pictures); strings.Contains(got.Says, "NATS") {
		t.Errorf("it warns of NATS, which isn't on that disk: %s", got.Says)
	}
	f := disk.Judge([]disk.Sample{sample(50 * gb)}, disk.Fine)
	f.Days, f.Fastest, f.PerDay, f.Level = 9.4, "history", 5*gb, disk.Notice
	expect(t, "soon", judgeDisk(f), Warning, "it's full in 9 days. What grows fastest is history, by 5.0 GB a day")
}

func TestQueue(t *testing.T) {
	t.Parallel()
	info := func(pending, delivered, acked uint64, working, asking int) *jetstream.ConsumerInfo {
		return &jetstream.ConsumerInfo{
			Name: "ingest", NumPending: pending, NumAckPending: working, NumWaiting: asking,
			Delivered: jetstream.SequenceInfo{Consumer: delivered}, AckFloor: jetstream.SequenceInfo{Consumer: acked},
		}
	}
	for name, tt := range map[string]struct {
		before, after *jetstream.ConsumerInfo
		level         Level
		says          string
	}{
		"idle":                   {info(0, 5, 5, 0, 1), info(0, 5, 5, 0, 1), Good, "0 messages wait"},
		"at work":                {info(40, 5, 5, 3, 0), info(30, 15, 12, 3, 0), Good, "30 messages wait, and the role ingest is at work on 3"},
		"nobody reads":           {info(40, 5, 5, 0, 0), info(41, 5, 5, 0, 0), Problem, "the role ingest isn't at work"},
		"stuck with some":        {info(40, 5, 5, 3, 0), info(40, 5, 5, 3, 0), Problem, "nothing moves"},
		"just asked":             {info(40, 5, 5, 0, 0), info(40, 5, 5, 0, 1), Good, "40 messages wait"},
		"catching up":            {info(33_000, 5, 5, 9, 0), info(30_000, 3005, 3005, 9, 0), Warning, "has caught up in 30 seconds"},
		"falling further behind": {info(33_000, 5, 5, 9, 0), info(34_000, 3005, 3005, 9, 0), Warning, "more come in than the role ingest gets through"},
	} {
		got := judgeQueue("OBS", tt.before, tt.after)
		expect(t, name, got, tt.level, tt.says)
		if got.About != "queue OBS" {
			t.Errorf("%s: it's about %q", name, got.About)
		}
	}
}

func TestIndex(t *testing.T) {
	t.Parallel()
	expect(t, "the same", judgeIndex(5000, 5000), Good, "5000 devices")
	expect(t, "some on their way", judgeIndex(5000, 4950), Good, "4950")
	expect(t, "a small one", judgeIndex(3, 0), Good, "0 devices in the index, 3 in the database")
	expect(t, "far behind", judgeIndex(5000, 2000), Warning, "2000 devices in the index, but 5000")
	expect(t, "too many", judgeIndex(100, 5000), Warning, "5000 devices in the index, but 100")
	if got := judgeGaps(0, 0); len(got) != 0 {
		t.Errorf("without gaps: %v", got)
	}
	gaps := judgeGaps(2, 1)
	expect(t, "a device that's refused", gaps[0], Warning, "devices (1)")
	expect(t, "a device with a lot", gaps[1], Good, "2 devices have more")
}

func TestComparedIndex(t *testing.T) {
	t.Parallel()
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	expect(t, "never", judgeCompared(compared{Since: *at(time.Hour)}, now), Good, "hasn't been compared with the database yet")
	expect(t, "not for days", judgeCompared(compared{Since: *at(99 * 24 * time.Hour), Finished: at(4 * 24 * time.Hour), Devices: 9}, now), Warning, "That should happen every day")
	expect(t, "all right", judgeCompared(compared{Finished: at(time.Hour), Devices: 9}, now), Good, "all 9 devices were right")
	expect(t, "being put right", judgeCompared(compared{Finished: at(time.Hour), Requested: at(-time.Minute), Devices: 9, Missing: 2, Old: 1}, now), Warning, "Of 9 devices, 2 were missing and 1 out of date, and 0 were there that are gone. They're being put right")
	expect(t, "not put right", judgeCompared(compared{Finished: at(time.Hour), Devices: 9, Missing: 2}, now), Warning, "after several tries to put it right")
	expect(t, "nobody does what was asked", judgeCompared(compared{Finished: at(5 * time.Hour), Requested: at(2 * time.Hour), Devices: 9}, now), Warning, "should have been compared again 2 hours ago")
	expect(t, "again", judgeCompared(compared{Finished: at(time.Hour), Devices: 9, Missing: 2, Again: 1}, now), Problem, "1 of them had been put right a day before")
	expect(t, "after a restore", judgeCompared(compared{Finished: at(time.Hour), Rebuilt: at(59 * time.Minute), Devices: 9, Ahead: 3}, now), Good, "because it was newer than the database")
	expect(t, "it can't be built again", judgeCompared(compared{Finished: at(time.Hour), Rebuilt: at(2 * time.Hour), Requested: at(time.Hour), Devices: 9, Ahead: 3}, now), Warning, "building it again isn't done yet")
}

func TestCertificateDates(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	expect(t, "new", judgeCertificate("of NATS", now.Add(3650*day), now, "x"), Good, "good until 2036")
	expect(t, "soon", judgeCertificate("of NATS", now.Add(12*day), now, "x"), Warning, "the one of NATS expires in 12 days")
	expect(t, "over", judgeCertificate("of NATS", now.Add(-3*day), now, "x"), Problem, "expired 3 days ago")

	expect(t, "fresh access", judgeAccess(now.Add(natsauth.UserTTL), now, "x"), Good, "renewed")
	expect(t, "just before it's renewed", judgeAccess(now.Add(natsauth.UserTTL-natsauth.RenewAfter), now, "x"), Good, "renewed")
	expect(t, "nobody renews it", judgeAccess(now.Add(3*time.Hour), now, "x"), Problem, "nobody renews it")
	expect(t, "it ran out", judgeAccess(now.Add(-time.Hour), now, "x"), Problem, "ran out 60 minutes ago")
}

func TestEyes(t *testing.T) {
	t.Parallel()
	long := now.Add(-30 * 24 * time.Hour)
	well := eye{Name: "well", Enrolled: long, Heard: before(20 * time.Second), Guard: text("ok")}
	with := func(name string, change func(*eye)) eye {
		e := well
		e.Name = name
		change(&e)
		return e
	}
	got := judgeEyes([]eye{
		well,
		with("attic", func(e *eye) { e.Heard = before(3 * time.Hour) }),
		with("barn", func(e *eye) { e.Guard = text("stale") }),
		with("cellar", func(e *eye) { e.Behind = before(time.Hour) }),
		with("closet", func(e *eye) { e.Twice = before(time.Minute) }),
		with("cupboard", func(e *eye) { e.Twice = before(time.Hour) }), // that's over
		with("den", func(e *eye) { e.Behind = before(time.Minute) }),   // it'll get there
		with("eaves", func(e *eye) { e.Failing = 2 }),
		with("foyer", func(e *eye) { e.Heard = nil }),
		// It enrolled again, and what it said before that doesn't count.
		with("garage", func(e *eye) { e.Enrolled, e.Heard = now.Add(-time.Hour), before(2*time.Hour) }),
		with("hall", func(e *eye) { e.Enrolled, e.Heard = now.Add(-time.Second), nil }), // just now
	}, now)
	want := []struct {
		level Level
		says  string
	}{
		{Good, "4 of 11 are well"},
		{Problem, "attic hasn't been heard from for 3 hours"},
		{Problem, "barn collects nothing"},
		{Warning, "cellar goes by old settings, and has for 60 minutes"},
		{Problem, "two machines have the keys of closet"},
		{Warning, "eaves has trouble with 2 of"},
		{Problem, "foyer has enrolled, and hasn't been heard from"},
		{Problem, "garage has enrolled, and hasn't been heard from"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d findings, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		expect(t, w.says, got[i], w.level, w.says)
	}
	if got := judgeEyes(nil, now); len(got) != 1 || got[0].Level != Good {
		t.Errorf("an installation without eyes: %+v", got)
	}
}

func TestBackups(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		last, since *time.Time
		level       Level
		says        string
	}{
		"just installed":      {nil, before(time.Hour), Good, "none yet"},
		"never":               {nil, before(25 * time.Hour), Warning, "nobody has ever made one"},
		"every night":         {before(20 * time.Hour), before(1000 * time.Hour), Good, "20 hours ago"},
		"not any more":        {before(8 * 24 * time.Hour), before(1000 * time.Hour), Warning, "8 days ago"},
		"the clock was ahead": {before(-time.Hour), before(1000 * time.Hour), Good, "the last one"},
	} {
		expect(t, name, judgeBackups(tt.last, *tt.since, now), tt.level, tt.says)
	}
	// setup.sh turns it on, and if that has been done, the service's own log says what's wrong.
	if got := judgeBackups(nil, *before(25 * time.Hour), now).Do; !strings.Contains(got, "deploy/compose/setup.sh") || !strings.Contains(got, "logs backup") {
		t.Errorf("what to do about it is %q", got)
	}
}

func TestWhatARestoreBringsBack(t *testing.T) {
	t.Parallel()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	old, never := ago(400*24*time.Hour), time.Time{}
	expect(t, "just now", judgeKept(ago(time.Minute), never, nil, old, now), Good, "written down for a restore 60 seconds ago")
	expect(t, "new", judgeKept(never, never, nil, ago(time.Minute), now), Good, "aren't written down for a restore yet")
	expect(t, "never", judgeKept(never, never, nil, old, now), Warning, "they were never written down")
	expect(t, "for long", judgeKept(ago(3*time.Hour), never, nil, old, now), Warning, "would lose those of the last 3 hours")
	expect(t, "it can't be read", judgeKept(never, never, errors.New("no such device"), old, now), Warning, "would lose the newest ones: no such device")
	expect(t, "it was damaged", judgeKept(ago(time.Minute), ago(5*time.Hour), nil, old, now), Warning, "was damaged 5 hours ago")
	expect(t, "it was damaged long ago", judgeKept(ago(time.Minute), ago(10*24*time.Hour), nil, old, now), Good, "written down for a restore")
}

func TestDirectories(t *testing.T) {
	t.Parallel()
	expect(t, "answers", judgeDirectory(asked{Name: "Campus"}, now), Good, `"Campus" answers`)
	expect(t, "doesn't answer", judgeDirectory(asked{Name: "Campus", Unasked: before(3 * time.Hour)}, now), Warning, "for 3 hours whether they're still there. Meanwhile, nobody notices here who leaves there.")
	expect(t, "refuses", judgeDirectory(asked{Name: "Campus", Unasked: before(time.Minute), Waits: before(-20 * time.Minute)}, now), Problem, "refused the service account, so nobody can sign in through it. It's asked again in 20 minutes. Meanwhile, nobody notices")
}

func TestVulnerabilitySources(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	judge := func(all ...catalog.Source) []Finding {
		byName := map[string]catalog.Source{}
		for _, s := range all {
			if !s.TriedAt.IsZero() {
				s.AppliedAt = s.TriedAt.Add(-time.Second)
			}
			byName[s.Name] = s
		}
		return judgeSources(byName, now)
	}
	only := func(name, says string, all ...catalog.Source) {
		t.Helper()
		got := judge(all...)
		if len(got) != 1 {
			t.Fatalf("%s: %d findings, want one: %+v", name, len(got), got)
		}
		expect(t, name, got[0], Warning, says)
	}
	only("old", "the data from NVD is 9 days old: no route to host",
		catalog.Source{Name: "epss"}, // nobody asks for it
		catalog.Source{Name: "kev", AsOf: *before(time.Hour), TriedAt: *before(time.Hour)},
		catalog.Source{Name: "nvd", AsOf: *before(9 * day), TriedAt: *before(time.Hour), Error: "no route to host"})
	only("none", "there's no data from NVD yet", catalog.Source{Name: "nvd", TriedAt: *before(time.Hour)})
	only("nobody has asked for two days", "the data from KEV is 4 days old", catalog.Source{Name: "kev", AsOf: *before(4 * day), TriedAt: *before(2 * day)})
	if got := judge(catalog.Source{Name: "kev", AsOf: *before(4 * day), TriedAt: *before(time.Hour)}); len(got) != 0 {
		t.Errorf("CISA has had nothing new over the holidays: %+v", got)
	}
	only("quiet", "KEV hasn't had anything new for 31 days", catalog.Source{Name: "kev", AsOf: *before(31 * day), TriedAt: *before(time.Hour)})

	// Whether or not anybody asks for it: a bundle can have it too.
	only("from the future", "the data from KEV is from "+now.Add(49*time.Hour).UTC().Format("2 January 2006")+", which is in the future",
		catalog.Source{Name: "kev", AsOf: *before(-49 * time.Hour)}, catalog.Source{Name: "epss", AsOf: *before(-20 * time.Hour), TriedAt: *before(time.Hour)})
}

// listening listens with a certificate that's good until a time, and returns its address and the
// certificate.
func listening(t *testing.T, until time.Time) (address, authority string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: until,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*tls.Conn).HandshakeContext(t.Context()); _ = conn.Close() }()
		}
	}()
	return "https://" + ln.Addr().String(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// swallowed returns an address where nobody answers, and nobody refuses either. That's what a firewall makes of
// one: a listener whose queue is full.
func swallowed(t *testing.T) string {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := errors.Join(unix.Bind(fd, &unix.SockaddrInet4{}), unix.Listen(fd, 0)); err != nil {
		t.Fatal(err)
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	at := net.JoinHostPort("127.0.0.1", strconv.Itoa(name.(*unix.SockaddrInet4).Port))
	for { // until it doesn't fit any more
		conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(t.Context(), "tcp", at)
		if err != nil {
			return "https://" + at
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
}

func TestEnrollmentEndpoint(t *testing.T) {
	t.Parallel()
	at, authority := listening(t, time.Now().Add(365*24*time.Hour))
	_, other := listening(t, time.Now().Add(365*24*time.Hour))
	soon, soonAuthority := listening(t, time.Now().Add(100*time.Hour))
	service, blocked := strings.TrimPrefix(at, "https://"), swallowed(t)
	for name, tc := range map[string]struct {
		e     endpoint
		level Level
		says  string
	}{
		"well":                   {endpoint{url: at, authority: authority}, Good, "eyes can get to it. Its certificate is good until"},
		"about to expire":        {endpoint{url: soon, authority: soonAuthority}, Warning, "expires in 4 days"},
		"from another authority": {endpoint{url: at, authority: other}, Problem, "eyes can't get to " + at},
		"nobody there":           {endpoint{url: "https://127.0.0.1:1", authority: authority, service: service, used: true}, Problem, "eyes can't get to"},
		"not an address":         {endpoint{url: "here", authority: authority}, Problem, "ENROLL_URL"},

		"a firewall, and an eye":       {endpoint{blocked, authority, service, true}, Good, "it's running, but this container can't try " + blocked + " itself, which is normal with a firewall like ufw on this host. An eye has been there within the last day. Its certificate is good until"},
		"a firewall, and no eye":       {endpoint{blocked, authority, service, false}, Good, "If an eye can't enroll, see if the firewall lets it in."},
		"a firewall, about to expire":  {endpoint{blocked, soonAuthority, strings.TrimPrefix(soon, "https://"), true}, Warning, "expires in 4 days"},
		"a firewall, and not running":  {endpoint{blocked, authority, "127.0.0.1:1", true}, Problem, "refused"},
		"a firewall, wrong name":       {endpoint{strings.Replace(blocked, "127.0.0.1", "127.0.0.2", 1), authority, service, true}, Problem, "not 127.0.0.2"},
		"no answer, and nothing known": {endpoint{url: blocked, authority: authority}, Problem, "timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			expect(t, name, enrollment(t.Context(), tc.e, time.Now(), "x"), tc.level, tc.says)
		})
	}
}

func TestSizesAndTimes(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]string{0: "0 bytes", 1023: "1023 bytes", 1024: "1.0 KB", 300 << 20: "300 MB", 5 << 40: "5.0 TB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, want %q", n, got, want)
		}
	}
	for d, want := range map[time.Duration]string{5 * time.Second: "5 seconds", 5 * time.Minute: "5 minutes", 47 * time.Hour: "47 hours", 49 * time.Hour: "2 days"} {
		if got := ago(d); got != want {
			t.Errorf("ago(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestWriting(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	for _, f := range []Finding{good("disk", "50%% full"), {Problem, "eye", "attic is silent", "Go there,\nand look."}} {
		if err := write(&b, f); err != nil {
			t.Fatal(err)
		}
	}
	want := "ok       disk          50% full\n" +
		"PROBLEM  eye           attic is silent\n" +
		"                       Go there,\n" +
		"                       and look.\n"
	if b.String() != want {
		t.Errorf("it's written as\n%s\nwant\n%s", b.String(), want)
	}
}
