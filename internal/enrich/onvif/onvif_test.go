package onvif

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

func (c *Camera) String() string {
	if c == nil {
		return "nothing"
	}
	return fmt.Sprintf("%q %q %q %q", c.Maker, c.Model, c.Firmware, c.Serial)
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xff, 0xfe // UTF-16LE BOM
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], v)
	}
	return b
}

func TestQuestion(t *testing.T) {
	t.Parallel()
	q := string(Question())
	if !strings.Contains(q, "GetDeviceInformation") || !strings.Contains(q, nsSOAP12) || !strings.Contains(q, nsDevice) {
		t.Fatalf("unexpected request: %s", q)
	}
	for _, forbidden := range []string{"Security", "Username", "Password", "Authorization", "Header"} {
		if strings.Contains(q, forbidden) {
			t.Errorf("request contains %q: %s", forbidden, q)
		}
	}
}

func TestReadAnswers(t *testing.T) {
	t.Parallel()
	const (
		soap12 = `<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <env:Body>
    <tds:GetDeviceInformationResponse>
      <tds:Manufacturer>Osprey Vision</tds:Manufacturer>
      <tds:Model>O3-Dome-4K</tds:Model>
      <tds:FirmwareVersion>5.7.12</tds:FirmwareVersion>
      <tds:SerialNumber>OS3-0042-991</tds:SerialNumber>
      <tds:HardwareId>HW-REV2</tds:HardwareId>
    </tds:GetDeviceInformationResponse>
  </env:Body>
</env:Envelope>`

		soap12DefaultNS = `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Header><Action>ignored</Action></Header><Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Manufacturer>Example Cam</Manufacturer><Model>C100</Model><FirmwareVersion>1.0.2</FirmwareVersion><SerialNumber>SN100</SerialNumber></GetDeviceInformationResponse></Body></Envelope>`

		soap12UnqualifiedChildren = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><Manufacturer>Example</Manufacturer><Model>Mini-2</Model><FirmwareVersion>2.0</FirmwareVersion><SerialNumber/></tds:GetDeviceInformationResponse></s:Body></s:Envelope>`

		soap11 = `<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <SOAP-ENV:Body>
    <tds:GetDeviceInformationResponse>
      <tds:Manufacturer>OldCam</tds:Manufacturer>
      <tds:Model>OC-1</tds:Model>
      <tds:FirmwareVersion>1.2</tds:FirmwareVersion>
      <tds:SerialNumber>00005E005301</tds:SerialNumber>
    </tds:GetDeviceInformationResponse>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>`

		iso8859 = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetDeviceInformationResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Manufacturer>M\xfcller Cam</tds:Manufacturer><tds:Model>M1</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>"

		onlyModel = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Model>Bare-1</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

		emptyResp = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Manufacturer/><Model>   </Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

		wrongNS = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://example.com/other"><Manufacturer>Fake</Manufacturer><Model>F1</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

		notSOAP = `<GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Manufacturer>Fake</Manufacturer><Model>F1</Model></GetDeviceInformationResponse>`

		doctype = `<!DOCTYPE s [<!ENTITY e "boom">]><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Model>&e;</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

		doctypePlain = `<!DOCTYPE s SYSTEM "http://192.0.2.1/x.dtd"><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Model>M1</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

		duplicateFields = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl"><Model>First</Model><Model>Second</Model><Manufacturer>One<extra>Ignored</extra></Manufacturer></GetDeviceInformationResponse></s:Body></s:Envelope>`
	)

	for name, tt := range map[string]struct {
		b    []byte
		want string
	}{
		"SOAP 1.2 standard":             {[]byte(soap12), `"Osprey Vision" "O3-Dome-4K" "5.7.12" "OS3-0042-991"`},
		"SOAP 1.2 default ns + header":  {[]byte(soap12DefaultNS), `"Example Cam" "C100" "1.0.2" "SN100"`},
		"SOAP 1.2 unqualified children": {[]byte(soap12UnqualifiedChildren), `"Example" "Mini-2" "2.0" ""`},
		"SOAP 1.1 fallback":             {[]byte(soap11), `"OldCam" "OC-1" "1.2" "00005E005301"`},
		"UTF-16LE":                      {utf16LE(strings.Replace(soap12, "UTF-8", "UTF-16", 1)), `"Osprey Vision" "O3-Dome-4K" "5.7.12" "OS3-0042-991"`},
		"ISO-8859-1":                    {[]byte(iso8859), `"Müller Cam" "M1" "" ""`},
		"only model":                    {[]byte(onlyModel), `"" "Bare-1" "" ""`},
		"duplicate and nested fields":   {[]byte(duplicateFields), `"One" "First" "" ""`},
		"all empty fields":              {[]byte(emptyResp), "nothing"},
		"wrong device namespace":        {[]byte(wrongNS), "nothing"},
		"bare XML without SOAP":         {[]byte(notSOAP), "nothing"},
		"HTML page":                     {[]byte("<html><body>Camera</body></html>"), "nothing"},
		"truncated response":            {[]byte(soap12[:len(soap12)-30]), "nothing"},
		"DOCTYPE rejected":              {[]byte(doctype), "nothing"},
		"DOCTYPE SYSTEM rejected":       {[]byte(doctypePlain), "nothing"},
		"too large":                     {append([]byte(soap12), bytes.Repeat([]byte(" "), maxInput)...), "nothing"},
		"empty":                         {nil, "nothing"},
	} {
		cam, err := Read(tt.b)
		if got := cam.String(); got != tt.want || (err == nil) != (cam != nil) {
			t.Errorf("%s:\ngot  %s, %v\nwant %s", name, got, err, tt.want)
		}
	}
}

func TestReadFaults(t *testing.T) {
	t.Parallel()
	const (
		notAuth12 = `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error"><env:Body><env:Fault><env:Code><env:Value>env:Sender</env:Value><env:Subcode><env:Value>ter:NotAuthorized</env:Value></env:Subcode></env:Code><env:Reason><env:Text xml:lang="en">Sender not Authorized</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>`

		nestedNotAuth12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:InvalidArgVal</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`

		wsseFailed12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>wsse:FailedAuthentication</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`

		wsseInvalidSec12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>wsse:InvalidSecurity</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`

		wsseInvalidTok11 = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>wsse:InvalidSecurityToken</faultcode><faultstring>Invalid security</faultstring></soap:Fault></soap:Body></soap:Envelope>`

		notAuth11 = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>ter:NotAuthorized</faultcode><faultstring>Unauthorized</faultstring></soap:Fault></soap:Body></soap:Envelope>`

		receiver12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code></s:Fault></s:Body></s:Envelope>`

		server11 = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>busy</faultstring></soap:Fault></soap:Body></soap:Envelope>`

		sender12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code></s:Fault></s:Body></s:Envelope>`

		client11 = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>bad request</faultstring></soap:Fault></soap:Body></soap:Envelope>`

		actionNotSupported = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>ter:ActionNotSupported</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`

		proseOnlyNotAuth = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text>NotAuthorized</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`

		htmlNotAuth = `<html><body>ter:NotAuthorized</body></html>`
	)

	for name, tt := range map[string]struct {
		body string
		want error
	}{
		"SOAP 1.2 ter:NotAuthorized":         {notAuth12, ErrLogin},
		"SOAP 1.2 nested ter:NotAuthorized":  {nestedNotAuth12, ErrLogin},
		"SOAP 1.2 wsse:FailedAuthentication": {wsseFailed12, ErrLogin},
		"SOAP 1.2 wsse:InvalidSecurity":      {wsseInvalidSec12, ErrLogin},
		"SOAP 1.1 wsse:InvalidSecurityToken": {wsseInvalidTok11, ErrLogin},
		"SOAP 1.1 NotAuthorized":             {notAuth11, ErrLogin},
		"SOAP 1.2 Receiver fault":            {receiver12, ErrLater},
		"SOAP 1.1 Server fault":              {server11, ErrLater},
		"SOAP 1.2 Sender fault":              {sender12, ErrUnsupported},
		"SOAP 1.1 Client fault":              {client11, ErrUnsupported},
		"ActionNotSupported is unsupported":  {actionNotSupported, ErrUnsupported},
		"prose NotAuthorized is not login":   {proseOnlyNotAuth, ErrUnsupported},
		"HTML NotAuthorized is not login":    {htmlNotAuth, errNoAnswer},
		"truncated NotAuthorized is ignored": {notAuth12[:len(notAuth12)-20], errNoAnswer},
	} {
		cam, err := Read([]byte(tt.body))
		if cam != nil || !errors.Is(err, tt.want) {
			t.Errorf("%s: got (%v, %v), want (nil, %v)", name, cam, err, tt.want)
		}
	}
}

// Hostile XML must stay bounded in both memory and work, and never return a camera.
func TestHostileXML(t *testing.T) {
	deep := strings.Repeat("<a>", 4000) + strings.Repeat("</a>", 4000)
	many := `<s:Envelope xmlns:s="` + nsSOAP12 + `"><s:Body>` + strings.Repeat("<a/>", 12000) + `</s:Body></s:Envelope>`
	longName := "<" + strings.Repeat("a", 30000) + "/>"
	hugeField := `<s:Envelope xmlns:s="` + nsSOAP12 + `"><s:Body><GetDeviceInformationResponse xmlns="` + nsDevice + `"><Model>` + strings.Repeat("M", maxInput-400) + `</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`

	for name, input := range map[string][]byte{
		"deep nesting":   []byte(deep),
		"many tokens":    []byte(many),
		"long elem name": []byte(longName),
		"huge model":     []byte(hugeField),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		cam, err := Read(input)
		runtime.ReadMemStats(&after)
		if took := after.TotalAlloc - before.TotalAlloc; took > 8<<20 {
			t.Errorf("%s allocated %d KB", name, took>>10)
		}
		if name == "huge model" {
			if err != nil || cam == nil || len(cam.Model) != maxField {
				t.Errorf("%s: got (%v, %v), want capped at %d", name, cam, err, maxField)
			}
			continue
		}
		if cam != nil || err == nil {
			t.Errorf("%s: got (%v, %v), want error", name, cam, err)
		}
	}
}

func TestInvalidUTF8(t *testing.T) {
	t.Parallel()
	// Test appendBounded directly on short, embedded, oversized, and mid-rune invalid UTF-8.
	var s string
	appendBounded(&s, []byte{0xff}, maxField)
	if s != "" || !utf8.ValidString(s) {
		t.Errorf("short invalid byte: got %q", s)
	}
	s = ""
	appendBounded(&s, []byte("Cam\xff-1"), maxField)
	if s != "Cam-1" || !utf8.ValidString(s) {
		t.Errorf("embedded invalid byte: got %q", s)
	}
	s = ""
	appendBounded(&s, append([]byte{0xff}, bytes.Repeat([]byte{'a'}, 600)...), maxField)
	if len(s) != maxField-1 || !utf8.ValidString(s) {
		t.Errorf("long leading invalid byte: len=%d valid=%t, want %d", len(s), utf8.ValidString(s), maxField-1)
	}
	s = ""
	appendBounded(&s, append(bytes.Repeat([]byte{'a'}, maxField-1), []byte("€")...), maxField)
	if len(s) != maxField-1 || !utf8.ValidString(s) {
		t.Errorf("truncated multi-byte rune: len=%d valid=%t, want %d", len(s), utf8.ValidString(s), maxField-1)
	}

	// End-to-end Read on invalid UTF-8 bytes in XML: either rejected or cleaned to valid UTF-8, never leaking invalid bytes.
	wrap := func(model []byte) []byte {
		var buf bytes.Buffer
		buf.WriteString(`<s:Envelope xmlns:s="` + nsSOAP12 + `"><s:Body><GetDeviceInformationResponse xmlns="` + nsDevice + `"><Model>`)
		buf.Write(model)
		buf.WriteString(`</Model></GetDeviceInformationResponse></s:Body></s:Envelope>`)
		return buf.Bytes()
	}
	for name, payload := range map[string][]byte{
		"short 0xff":           {0xff},
		"embedded 0xff":        []byte("Cam\xff-1"),
		"long leading 0xff":    append([]byte{0xff}, bytes.Repeat([]byte{'a'}, 600)...),
		"truncated multi-byte": append(bytes.Repeat([]byte{'a'}, maxField-1), []byte("€")...),
	} {
		cam, err := Read(wrap(payload))
		if err == nil && (cam == nil || !utf8.ValidString(cam.Model) || len(cam.Model) > maxField) {
			t.Errorf("%s: leaked invalid or oversized Model: %+v", name, cam)
		}
	}
	// Truncated valid multi-byte rune at maxField must still succeed cleanly.
	cam, err := Read(wrap(append(bytes.Repeat([]byte{'a'}, maxField-1), []byte("€")...)))
	if err != nil || cam == nil || len(cam.Model) != maxField-1 || !utf8.ValidString(cam.Model) {
		t.Errorf("truncated multi-byte rune through Read: got (%v, %v), want %d valid bytes", cam, err, maxField-1)
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><tds:Manufacturer>A</tds:Manufacturer><tds:Model>B</tds:Model><tds:FirmwareVersion>1.0</tds:FirmwareVersion><tds:SerialNumber>S1</tds:SerialNumber></tds:GetDeviceInformationResponse></s:Body></s:Envelope>`))
	f.Add([]byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`))
	f.Add([]byte(`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		cam, err := Read(b)
		cam2, err2 := Read(b)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic Read: %v vs %v", err, err2)
		}
		if err != nil {
			if cam != nil {
				t.Errorf("non-nil camera on err %v", err)
			}
			return
		}
		if cam == nil || *cam != *cam2 {
			t.Fatalf("nil or nondeterministic camera: %+v vs %+v", cam, cam2)
		}
		if len(cam.Maker) > maxField || len(cam.Model) > maxField || len(cam.Firmware) > maxField || len(cam.Serial) > maxField {
			t.Errorf("field exceeded maxField: %+v", cam)
		}
		if !utf8.ValidString(cam.Maker) || !utf8.ValidString(cam.Model) || !utf8.ValidString(cam.Firmware) || !utf8.ValidString(cam.Serial) {
			t.Errorf("invalid UTF-8 in camera: %+v", cam)
		}
		if cam.Maker == "" && cam.Model == "" && cam.Firmware == "" && cam.Serial == "" {
			t.Errorf("empty camera returned without error")
		}
	})
}
