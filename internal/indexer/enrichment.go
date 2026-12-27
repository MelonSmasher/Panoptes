package indexer

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// maxHTML is how much of a page is searched, in bytes. Postgres has a little more of it.
const maxHTML = 16 << 10

// HTTP is the page at "/".
type HTTP struct {
	// Host has the names of the server's sites, with the one first that the page was asked by, if the address alone got none.
	Host        Names    `json:"host,omitempty"`
	Status      uint32   `json:"status,omitempty"`
	Title       string   `json:"title,omitempty"`
	TitleHash   *int32   `json:"title_hash,omitempty"`
	HTML        string   `json:"html,omitempty"`
	HTMLHash    *int32   `json:"html_hash,omitempty"`
	HeadersHash *int32   `json:"headers_hash,omitempty"`
	ServerHash  *int32   `json:"server_hash,omitempty"`
	Favicon     *Favicon `json:"favicon,omitempty"`
	// Components and Categories are the web technologies that it uses, and what they are. Versions are those whose version is known, with
	// their names: "jQuery 3.6.0".
	Components []string `json:"component,omitempty"`
	Versions   []string `json:"component_version,omitempty"`
	Categories []string `json:"component_category,omitempty"`
	// Server, Location and Redirects are only for display.
	Server    string   `json:"server,omitempty"`
	Location  string   `json:"location,omitempty"`
	Redirects []string `json:"redirects,omitempty"`
}

// Names are several, or one that isn't in a list: that's how the index had them until projection 30, and it's searched until there's a new one.
type Names []string

// UnmarshalJSON implements json.Unmarshaler.
func (n *Names) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*n = Names{one}
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	*n = list
	return nil
}

// Favicon is a page's icon.
type Favicon struct {
	Hash     int32  `json:"hash"`
	Location string `json:"location,omitempty"`
}

// SSL is what a service said while setting up TLS.
type SSL struct {
	// Text has every word in the certificate's names, for searching all of them at once.
	Text       string       `json:"text,omitempty"`
	Cert       *Certificate `json:"cert,omitempty"`
	ChainCount uint32       `json:"chain_count"`
	Versions   []string     `json:"version,omitempty"`
	Cipher     *Cipher      `json:"cipher,omitempty"`
	ALPN       []string     `json:"alpn,omitempty"`
	JARM       string       `json:"jarm,omitempty"`
	JA3S       string       `json:"ja3s,omitempty"`
	// OnlyAgreed says that Versions is just the one that was agreed on, and that the others weren't tried. It's
	// only for display.
	OnlyAgreed bool `json:"only_agreed,omitempty"`
}

// Certificate is the server's own.
type Certificate struct {
	Subject Subject `json:"subject"`
	Issuer  Issuer  `json:"issuer"`
	Expired bool    `json:"expired"`
	// Fingerprints are its SHA-1 and SHA-256.
	Fingerprints []string  `json:"fingerprint,omitempty"`
	Serial       string    `json:"serial,omitempty"`
	Algorithm    string    `json:"alg,omitempty"`
	Key          PublicKey `json:"pubkey"`
	Extensions   []string  `json:"extension,omitempty"`
	// The rest is only for display.
	SelfSigned bool `json:"self_signed"`
	// Expiring says that it runs out soon. Package results decides when that is.
	Expiring bool      `json:"expiring"`
	Issued   time.Time `json:"issued,omitzero"`
	Expires  time.Time `json:"expires,omitzero"`
}

// Subject is who a certificate is for.
type Subject struct {
	// Names has its common name first, and then the others that it's for.
	Names []string `json:"cn,omitempty"`
	DN    string   `json:"dn,omitempty"`
}

// Issuer is who signed a certificate.
type Issuer struct {
	Name string `json:"cn,omitempty"`
	DN   string `json:"dn,omitempty"`
}

// PublicKey is a certificate's public key.
type PublicKey struct {
	Type string `json:"type,omitempty"`
	Bits uint32 `json:"bits,omitempty"`
}

// Cipher is what was agreed on.
type Cipher struct {
	Name    string `json:"name,omitempty"`
	Bits    uint32 `json:"bits,omitempty"`
	Version string `json:"version,omitempty"`
}

// SSH is an SSH server's host key and algorithms.
type SSH struct {
	Type        string `json:"type,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Shared says that other devices have the same key. It's nil if the server hasn't shown any. How many Others isn't in the
	// index: that changes with each of them.
	Shared *bool  `json:"shared,omitempty"`
	Others int    `json:"-"`
	HASSH  string `json:"hassh,omitempty"`
	// Weak are the outdated ones among its algorithms, in order.
	Weak []string `json:"weak,omitempty"`
}

// SMB is Windows' file sharing.
type SMB struct {
	Versions []string `json:"version,omitempty"`
	Signing  string   `json:"signing,omitempty"`
}

var signing = map[enrichv1.SmbSigning]string{
	enrichv1.SmbSigning_SMB_SIGNING_REQUIRED: "required", enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL: "optional", enrichv1.SmbSigning_SMB_SIGNING_OFF: "off",
}

// App is the application that a web page belongs to, such as Nextcloud behind nginx.
type App struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// appOf returns nil if a service says nothing of one. What it says about a device or a component is no application.
func appOf(s *enrichv1.Service) *App {
	for _, a := range s.GetAbout() {
		if a.GetSubject() == enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION {
			return &App{Name: a.GetName(), Version: a.GetVersion()}
		}
	}
	return nil
}

// Self is what a device says of itself when it's asked, such as a lamp's bridge. It's its own word.
type Self struct {
	Maker    string `json:"maker,omitempty"`
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	// Readings are what it keeps count of. No filter finds them.
	Readings []Reading  `json:"reading,omitempty"`
	ReadAt   *time.Time `json:"read_at,omitempty"`
}

// Reading is how much of something a device says is left, or how full or how many. Value is nil if it doesn't know.
type Reading struct {
	Kind  string `json:"kind"`
	Name  string `json:"name,omitempty"`
	Value *int64 `json:"value,omitempty"`
	Some  bool   `json:"some,omitempty"`
}

// The kinds of readings.
const (
	SupplyLeft   = "supply_left"
	WasteFull    = "waste_full"
	PagesPrinted = "pages_printed"
)

var readingKinds = map[enrichv1.ReadingKind]string{
	enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT: SupplyLeft, enrichv1.ReadingKind_READING_KIND_WASTE_FULL: WasteFull, enrichv1.ReadingKind_READING_KIND_PAGES_PRINTED: PagesPrinted,
}

// selfOf returns nil if a service says nothing of the device.
func selfOf(s *enrichv1.Service) *Self {
	for _, a := range s.GetAbout() {
		if a.GetSubject() != enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE {
			continue
		}
		self := Self{Maker: a.GetMaker(), Model: a.GetModel(), Serial: a.GetSerialNumber(), Firmware: a.GetFirmware()}
		for _, r := range a.GetReadings() {
			if kind := readingKinds[r.GetKind()]; kind != "" && (r.Value != nil || r.GetSomeLeft()) { // or it doesn't know
				self.Readings = append(self.Readings, Reading{Kind: kind, Name: r.GetName(), Value: r.Value, Some: r.GetSomeLeft()})
			}
		}
		if len(self.Readings) > 0 {
			at := a.GetObservedAt().AsTime()
			self.ReadAt = &at
		}
		if self.Maker+self.Model+self.Serial+self.Firmware != "" || len(self.Readings) > 0 {
			return &self
		}
	}
	return nil
}

// Screenshot is a picture of the page at "/", or at where that leads.
type Screenshot struct {
	// Hash is the same for pages that look exactly the same.
	Hash int32 `json:"hash"`
	// Labels say what it shows: so far only labelLogin.
	Labels []string `json:"label,omitempty"`
	// Text is what a machine has read in it.
	Text string `json:"ocr_text,omitempty"`
	// ID is the name that the API has the picture under, and TakenAt when it was taken. They're only
	// for display.
	ID      string    `json:"id"`
	TakenAt time.Time `json:"taken_at,omitzero"`
}

// labelLogin is for a page that asks for a password.
const labelLogin = "login"

var (
	passwordField = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	passwordWord  = regexp.MustCompile(`(?i)\b(password|passcode|passphrase)\b`)
)

// describe fills in what a worker found out, from the form that it's stored in. If that can't be
// read, the service is still there with its port, rather than keeping the device out of the
// index.
func (a *activeRow) describe(found []byte, expired, expiring bool, others int) {
	s := &enrichv1.Service{}
	if found == nil || proto.Unmarshal(found, s) != nil {
		return
	}
	a.Protocol, a.Data, a.Product, a.Version, a.CPEs, a.OS = s.GetProtocol(), s.GetData(), s.GetProduct(), s.GetVersion(), s.GetCpes(), s.GetOs()
	if len(a.CPEs) > 0 {
		unchecked := match.Unchecked(a.CPEs)
		a.Unchecked = &unchecked
	}
	a.App, a.PassedOn = appOf(s), proxies.Elsewhere(s)
	a.Self = nil
	if !proxies.Of(s).Behind() {
		a.Self = selfOf(s)
	}
	hasSSL := s.GetSsl() != nil
	a.HasSSL = &hasSSL
	if h := s.GetHttp(); h != nil {
		a.HTTP = page(h)
	} else if len(a.sites) > 0 {
		a.HTTP = &HTTP{} // it has nothing for the address alone
	}
	a.OtherSites = a.real
	if a.AskedAs = s.GetAskedAs(); slices.Contains(a.sites[:min(a.real, len(a.sites))], a.AskedAs) {
		a.OtherSites--
	} else if a.real > 0 && slices.Contains(a.sites, a.AskedAs) {
		a.AskedAs = "" // it's known to be only a name, and there are sites. The next scan asks by one of them.
	}
	if a.HTTP != nil {
		if a.AskedAs != "" {
			a.HTTP.Host = Names{a.AskedAs}
		}
		for _, name := range a.sites {
			if name != a.AskedAs {
				a.HTTP.Host = append(a.HTTP.Host, name)
			}
		}
	}
	hasScreenshot := s.GetScreenshot() != nil
	a.HasScreenshot = &hasScreenshot
	if hasScreenshot {
		a.Screenshot = pictured(s)
	}
	if hasSSL {
		a.SSL = secured(s.GetSsl(), expired, expiring)
	}
	if k := s.GetSsh(); k != nil {
		a.SSH = &SSH{Type: k.GetType(), Fingerprint: k.GetFingerprint(), HASSH: k.GetHassh(), Weak: weakIn(k)}
		if k.GetFingerprint() != "" {
			shared := others > 0
			a.SSH.Shared, a.SSH.Others = &shared, others
		}
	}
	if f := s.GetSmb(); f != nil {
		a.SMB = &SMB{Versions: f.GetVersions(), Signing: signing[f.GetSigning()]}
	}
	if u := s.GetUpnp(); u != nil {
		a.UPnP = &UPnP{DeviceType: u.GetDeviceType(), Manufacturer: u.GetManufacturer(), ModelName: u.GetModelName(), FriendlyName: u.GetFriendlyName()}
	}
}

func page(h *enrichv1.Http) *HTTP {
	out := &HTTP{
		Status: min(h.GetStatus(), largest), Title: h.GetTitle(), TitleHash: h.TitleHash, HTML: h.GetHtml(), HTMLHash: h.HtmlHash,
		HeadersHash: h.HeadersHash, ServerHash: h.ServerHash, Server: h.GetServer(), Location: h.GetLocation(), Redirects: h.GetRedirects(),
	}
	if len(out.HTML) > maxHTML {
		out.HTML = strings.Clone(strings.ToValidUTF8(out.HTML[:maxHTML], "")) // or else it holds on to all of the page
	}
	if f := h.GetFavicon(); f != nil {
		out.Favicon = &Favicon{f.GetHash(), f.GetLocation()}
	}
	for _, c := range h.GetComponents() {
		out.Components = append(out.Components, c.GetName())
		if c.GetVersion() != "" {
			out.Versions = append(out.Versions, c.GetName()+" "+c.GetVersion())
		}
		out.Categories = append(out.Categories, c.GetCategories()...)
	}
	out.Categories = sorted(out.Categories)
	return out
}

func pictured(s *enrichv1.Service) *Screenshot {
	p := s.GetScreenshot()
	out := &Screenshot{Hash: p.GetHash(), Text: p.GetOcrText(), ID: p.GetUploadId(), TakenAt: p.GetTakenAt().AsTime()}
	// Many pages only make their form in the browser, so it isn't in the HTML. Then the word is in
	// the picture.
	if passwordField.MatchString(s.GetHttp().GetHtml()) || passwordWord.MatchString(out.Text) {
		out.Labels = []string{labelLogin}
	}
	return out
}

func secured(s *enrichv1.Ssl, expired, expiring bool) *SSL {
	out := &SSL{ChainCount: min(s.GetChainCount(), largest), Versions: s.GetVersions(), ALPN: s.GetAlpn(), JARM: s.GetJarm(), JA3S: s.GetJa3S(), OnlyAgreed: s.GetOnlyAgreed()}
	if c := s.GetCipher(); c != nil {
		out.Cipher = &Cipher{c.GetName(), min(c.GetBits(), largest), c.GetVersion()}
	}
	c := s.GetCert()
	if c == nil {
		return out
	}
	names := append([]string{c.GetSubjectCn()}, c.GetSubjectAltNames()...)
	names = slices.DeleteFunc(names, func(n string) bool { return n == "" })
	out.Cert = &Certificate{
		Subject: Subject{names, c.GetSubject()}, Issuer: Issuer{c.GetIssuerCn(), c.GetIssuer()}, Expired: expired,
		Fingerprints: []string{hex.EncodeToString(c.GetSha1()), hex.EncodeToString(c.GetSha256())},
		Serial:       c.GetSerial(), Algorithm: c.GetAlg(), Key: PublicKey{c.GetPubkeyType(), min(c.GetPubkeyBits(), largest)}, Extensions: c.GetExtensions(),
		SelfSigned: c.GetSelfSigned(), Expiring: expiring && !expired,
	}
	// Some have a date that isn't one.
	if at := c.GetNotBefore(); at != nil {
		out.Cert.Issued = at.AsTime()
	}
	if at := c.GetNotAfter(); at != nil {
		out.Cert.Expires = at.AsTime()
	}
	out.Text = strings.Join(append([]string{c.GetSubject(), c.GetIssuer()}, c.GetSubjectAltNames()...), "\n")
	return out
}
