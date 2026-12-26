package probe

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
)

// These are the questions for the exact version of what a device runs. Each is one request, nobody signs in for any of them, and
// none changes anything. internal/enrich/about/rules.yaml says where they go.

// airplayAsk is a property list with {qualifier: [txtAirPlay]}. It asks for the record that the device also announces over mDNS. That's
// what an iPhone sends first, and nothing shows up on the screen: only pairing does that.
var airplayAsk = []byte("bplist00\xd1\x01\x02Yqualifier\xa1\x03ZtxtAirPlay" + "\x08\x0b\x15\x17" + strings.Repeat("\x00", 6) + "\x01\x01" +
	strings.Repeat("\x00", 7) + "\x04" + strings.Repeat("\x00", 15) + "\x22")

// castPath names what's wanted, so that the answer leaves out the networks around it and where it stands.
const castPath = "/setup/eureka_info?params=build_info,device_info"

// winrmAsk asks for the challenge that a login would start with, as with SMB and RDP. WinRM only takes it as Negotiate.
var winrmAsk = "Authorization: Negotiate " + base64.StdEncoding.EncodeToString(ntlmHello) + "\r\nContent-Length: 0\r\n"

// esxiAsk is the call that every client of vSphere makes before it signs in, to find out what it's talking to.
var esxiAsk = []byte(`<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>` +
	`<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></soapenv:Body></soapenv:Envelope>`)

func askAirPlay(conn net.Conn, host string) (*page, error) {
	return request(conn, http.MethodGet, host, "/info", "Content-Type: application/x-apple-binary-plist\r\nContent-Length: "+strconv.Itoa(len(airplayAsk))+"\r\n", about.MaxAnswer+1, airplayAsk...)
}

func askWinRM(conn net.Conn, host string) (*page, error) {
	return request(conn, http.MethodPost, host, "/wsman", winrmAsk, about.MaxAnswer+1)
}

func askESXi(conn net.Conn, host string) (*page, error) {
	return post(conn, host, "/sdk", "text/xml; charset=utf-8", esxiAsk, about.MaxAnswer+1)
}

var (
	appleModel = regexp.MustCompile(`^(?:MacBook(?:Air|Pro)?|Macmini|iMac(?:Pro)?|MacPro|Mac|AppleTV|AudioAccessory)\d{1,3},\d{1,3}$`)
	release    = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){1,3}$`)
	castBuild  = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,9}$`)
	winBuild   = regexp.MustCompile(`^\d{1,2}\.\d\.\d{4,5}$`) // Samba and others say 6.1.0
	esxiBuild  = regexp.MustCompile(`^\d{5,9}$`)
)

// ofAirPlay reads the model and the version of the system, if it's one of Apple's own devices. Whoever else takes AirPlay has a version
// of the program there, or none.
func ofAirPlay(one *about.Question, b []byte) *enrichv1.About {
	model, version := inRecord(b, "model"), inRecord(b, "osvers")
	if !bytes.HasPrefix(b, []byte("bplist00")) || !appleModel.MatchString(model) || !release.MatchString(version) {
		return nil
	}
	a := one.New()
	a.Maker, a.Model, a.Version = "Apple", model, version
	return a
}

// inRecord finds a value in a TXT record, wherever that is in an answer. Each text in it has its length in front, so nobody has to take the
// list apart that it comes in.
func inRecord(b []byte, key string) string {
	key += "="
	for at := 1; at < len(b); at++ {
		next := bytes.Index(b[at:], []byte(key))
		if next < 0 {
			return ""
		}
		at += next
		if n := int(b[at-1]); n >= len(key) && at+n <= len(b) {
			return string(b[at+len(key) : at+n])
		}
	}
	return ""
}

// ofCast reads the firmware of what Google makes itself. A television has a version of its own, and this is only that of the program in it.
func ofCast(one *about.Question, b []byte) *enrichv1.About {
	const build, maker, model = "build_info.cast_build_revision", "device_info.manufacturer", "device_info.model_name"
	v := about.JSON(b, build, maker, model)
	if !castBuild.MatchString(v[build]) || !strings.HasPrefix(v[maker], "Google") || strings.Contains(v[model], "Google TV") {
		return nil
	}
	a := one.New()
	a.Maker, a.Model, a.Firmware = "Google", about.Plain(v[model]), v[build]
	return a
}

// ofWinRM reads the version of Windows in the challenge. The names in there aren't kept.
func ofWinRM(one *about.Question, h http.Header) *enrichv1.About {
	for _, said := range h.Values("WWW-Authenticate") {
		scheme, token, _ := strings.Cut(strings.TrimSpace(said), " ")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil || !strings.EqualFold(scheme, "Negotiate") {
			continue
		}
		if c := ntlmChallenge(raw); c != nil && winBuild.MatchString(c.version) {
			a := one.New()
			a.Version = c.version
			return a
		}
	}
	return nil
}

// ofESXi reads the version and the build, in the form that package classify has for it. A vCenter answers the same call, and isn't one.
func ofESXi(one *about.Question, b []byte) *enrichv1.About {
	const at = "Envelope.Body.RetrieveServiceContentResponse.returnval.about."
	v := about.XML(b, at+"apiType", at+"version", at+"build")
	if v[at+"apiType"] != "HostAgent" || !release.MatchString(v[at+"version"]) || !esxiBuild.MatchString(v[at+"build"]) {
		return nil
	}
	a := one.New()
	a.Version = v[at+"version"] + "-build-" + v[at+"build"]
	return a
}
