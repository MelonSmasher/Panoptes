// Package nps imports network authentication events independently of device sightings.
package nps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

type Post struct {
	Oldest  time.Time
	Gap     *Gap
	Records []json.RawMessage
	// From is the address that it came from. The server doesn't say it, so it isn't in what it sends.
	From netip.Addr `json:"-"`
}

// Sender is the address in a request's RemoteAddr, or the zero Addr if there's none.
func Sender(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// Inet is an address for the database, or NULL if there's none.
func Inet(a netip.Addr) *netip.Addr {
	if !a.IsValid() {
		return nil
	}
	return &a
}

type Gap struct{ Since, Until time.Time }
type Record struct {
	Event                    int
	Computer, HostSyntax     bool
	Number                   int64
	At                       time.Time
	MAC, Port                string
	SID, Account, Host       string
	Policy, NAS, NASAddress  string
	Authentication, Provider string
	// CalledStationID has the name of the Wi-Fi, if it's a successful sign-in to one. See wifi.
	CalledStationID string `json:",omitempty"`

	// These are only in records of event 6273. Name is what somebody typed, or their device sent. It can be a password, so Import takes
	// it out of the record before it does anything else with it: see Importer.refused.
	Name string `json:",omitempty"`
	// Reason is NPS's code. 0: a script from before doesn't send it.
	Reason int `json:",omitempty"`
	// NASPort is the number that a switch gave for the port.
	NASPort int64 `json:",omitempty"`

	// If it has waited for its device, it can stand for several that say the same: it's the newest, first is when the first one was, and times
	// how many there are. No server can send that. See waiting.
	first time.Time
	times int
}

// since is when the first of those was that it stands for.
func (r *Record) since() time.Time {
	if r.first.IsZero() || r.first.After(r.At) {
		return r.At
	}
	return r.first
}

// total is how many it stands for.
func (r *Record) total() int { return max(r.times, 1) }

type Answer struct {
	Accepted int `json:"accepted"`
	Refused  int `json:"refused"`
}

var (
	sid     = regexp.MustCompile(`^S-1-[0-9]{1,15}(-[0-9]{1,10}){1,15}$`)
	mac     = regexp.MustCompile(`^[0-9a-fA-F]{12}$`)
	host    = regexp.MustCompile(`(?i)^host/([a-z0-9_-]{1,63})(\.[a-z0-9_-]{1,63})*\.?$`)
	compact = strings.NewReplacer(":", "", "-", "", ".", "")
)

// readable reports whether these are short enough, and text.
func readable(all ...string) bool {
	return !slices.ContainsFunc(all, func(s string) bool { return len(s) > 512 || strings.ContainsFunc(s, unicode.IsControl) })
}

// plain writes a record's MAC address as everywhere else. It reports whether that's a device's own, on a cable or a Wi-Fi, and the rest
// of the record is text.
func (r *Record) plain() bool {
	if !readable(r.Host, r.Policy, r.NAS, r.NASAddress, r.Authentication, r.Provider) {
		return false
	}
	m := strings.ToLower(compact.Replace(r.MAC))
	if !mac.MatchString(m) || m == "000000000000" || strings.ContainsRune("13579bdf", rune(m[1])) || (r.Port != "Ethernet" && r.Port != "Wi-Fi") {
		return false
	}
	r.MAC = m[0:2] + ":" + m[2:4] + ":" + m[4:6] + ":" + m[6:8] + ":" + m[8:10] + ":" + m[10:12]
	return true
}

// passedOn reports whether another server decided. Then nobody here has looked up the account.
func (r *Record) passedOn() bool {
	provider := strings.ToLower(r.Provider)
	return strings.Contains(provider, "radius") || strings.Contains(provider, "proxy")
}

// proven reports whether somebody has checked a password or a certificate: with 802.1X, that's EAP or PEAP. A server can also be told to let
// everybody in, and then an account is only a name.
//
// Not settled: with PEAP, a client can send another name on the outside than the one that it proves. If the server's log has the outer one,
// somebody with an account of their own could give their own device the Windows of another computer. That's all they could do.
func (r *Record) proven() bool {
	return strings.EqualFold(r.Authentication, "EAP") || strings.EqualFold(r.Authentication, "PEAP")
}

func (r *Record) classify() (kind, key string) {
	// Before anything can refuse the record, and never a reason to: at worst, nobody knows the Wi-Fi's name. What isn't a
	// name goes, because records wait in the database, which doesn't take every character.
	if r.wifi() == "" {
		r.CalledStationID = ""
	}
	if !r.plain() || !readable(r.Account, r.SID) {
		return "", ""
	}
	if r.Event == 6273 {
		match := host.FindStringSubmatch(r.Host)
		if match == nil {
			return "", ""
		}
		r.Account = match[1]
		r.SID = ""
		r.Policy = ""
		return "hint", ""
	}
	if policy := []rune(r.Policy); len(policy) > 100 {
		r.Policy = otherPolicy
	}
	r.Host = ""
	r.Account = strings.TrimSpace(r.Account)
	if r.Event != 6272 || !sid.MatchString(r.SID) || r.SID == "S-1-0-0" || r.passedOn() || strings.HasPrefix(strings.ToLower(r.Account), "host/") {
		return "", ""
	}
	local := r.Account[strings.LastIndexAny(r.Account, "\\/")+1:]
	local, _, _ = strings.Cut(local, "@")
	if local == "" || local == "-" || strings.EqualFold(local, "anonymous") || mac.MatchString(compact.Replace(local)) {
		return "", ""
	}
	// Only a directory path needs the syntax of the outer name. Never
	// let a supplied host name override a resolved domain account or UPN.
	domain, name, qualified := strings.Cut(r.Account, "\\")
	if strings.Contains(r.Account, "/") {
		if qualified || strings.HasPrefix(r.Account, "/") || strings.Contains(r.Account, "//") || strings.Count(r.Account, "/") < 2 {
			return "", ""
		}
		if r.Computer {
			return "computer", r.SID
		}
		if r.HostSyntax {
			r.Policy = ""
			return "hint", ""
		}
		return "person", r.SID
	} else if qualified {
		if domain == "" || name == "" || strings.ContainsAny(name, "@\\") {
			return "", ""
		}
	} else if user, realm, ok := strings.Cut(r.Account, "@"); !ok || user == "" || realm == "" || strings.Contains(realm, "@") {
		return "", ""
	}
	if strings.HasSuffix(local, "$") {
		return "computer", r.SID
	}
	return "person", r.SID
}

func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

var errBusy = errors.New("busy")
var errSpan = errors.New("invalid log coverage")

// CheckKey reserves an attempt before opening a transaction. It returns
// nil to throttle a client, or a callback to record whether its key worked.
type CheckKey func(hash, remote string) func(result error)

var clock = time.Now

func Handler(im *Importer, check CheckKey, log *slog.Logger) http.HandlerFunc {
	var mu sync.Mutex
	seen := map[string]time.Time{}
	refuse := func(r *http.Request, w http.ResponseWriter, status int, reason string) {
		w.WriteHeader(status)
		if log == nil {
			return
		}
		t, from := clock().UTC(), r.RemoteAddr
		if ap, err := netip.ParseAddrPort(from); err == nil {
			from = ap.Addr().String()
		}
		if a, err := netip.ParseAddr(from); err == nil {
			from = a.Unmap().String()
			if a.Unmap().Is6() {
				from = netip.PrefixFrom(a, 64).Masked().String()
			}
		}
		mu.Lock()
		defer mu.Unlock()
		maps.DeleteFunc(seen, func(_ string, v time.Time) bool { return t.Sub(v) >= time.Minute })
		key := from
		if seen[key].IsZero() && len(seen) >= 20 {
			key = "*"
		}
		if !seen[key].IsZero() {
			return
		}
		seen[key] = t
		log.WarnContext(r.Context(), "network sign-in post refused", "reason", reason, "status", status, "from", from)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(token, "nps_") {
			refuse(r, w, 401, "unknown key")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			refuse(r, w, 413, "bad JSON")
			return
		}
		var p Post
		if json.Unmarshal(body, &p) != nil || len(p.Records) > 100 {
			refuse(r, w, 400, "bad JSON")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
		defer cancel()
		hash := Hash(token)
		report := check(hash, r.RemoteAddr)
		if report == nil {
			refuse(r, w, http.StatusTooManyRequests, "throttled")
			return
		}
		p.From = Sender(r.RemoteAddr)
		a, err := im.Import(ctx, hash, p, clock().UTC())
		report(err)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			refuse(r, w, 401, "unknown key")
		case errors.Is(err, errSpan):
			refuse(r, w, 400, "coverage")
		case errors.Is(err, errBusy):
			refuse(r, w, 429, "throttled")
		case err != nil:
			refuse(r, w, 503, "database")
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(a)
		}
	}
}
