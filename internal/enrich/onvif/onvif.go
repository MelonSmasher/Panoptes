// Package onvif asks an ONVIF camera who made it, which model it is, what firmware it runs, and its serial number.
// The ONVIF Core Specification (devicemgmt.wsdl) has one read-only question for that, GetDeviceInformation. It changes
// nothing on the device and sends no credentials: any camera that wants a login answers with HTTP 401/403 or a SOAP
// NotAuthorized fault, and isn't asked again.
//
// Everything in an answer comes from the network and can be hostile. Nesting depth, token counts, names, and field
// lengths are bounded, and DTD declarations are rejected.
package onvif

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

const (
	// Path is where ONVIF cameras serve device management by the ONVIF Core Specification.
	Path = "/onvif/device_service"
	// Action is the SOAP 1.2 action for GetDeviceInformation.
	Action = "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation"
	// Type is the SOAP 1.2 Content-Type for GetDeviceInformation.
	Type = `application/soap+xml; charset=utf-8; action="` + Action + `"`
	// Accept is the Accept header sent with the request.
	Accept = "application/soap+xml, text/xml"

	nsSOAP12 = "http://www.w3.org/2003/05/soap-envelope"
	nsSOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"
	nsDevice = "http://www.onvif.org/ver10/device/wsdl"

	// Limits against hostile XML: a valid GetDeviceInformationResponse or Fault is a few hundred bytes and depth 4-6.
	maxInput  = 64 << 10
	maxDepth  = 32
	maxTokens = 4096
	maxName   = 128
	maxField  = 512
)

var requestBody = []byte(`<?xml version="1.0" encoding="utf-8"?>` +
	`<s:Envelope xmlns:s="` + nsSOAP12 + `">` +
	`<s:Body><GetDeviceInformation xmlns="` + nsDevice + `"/></s:Body>` +
	`</s:Envelope>`)

// Question returns the SOAP 1.2 GetDeviceInformation request body. It carries no Security header and no credentials.
func Question() []byte { return bytes.Clone(requestBody) }

// Camera is what an ONVIF camera says of itself. What it doesn't say is empty.
type Camera struct {
	Maker, Model, Firmware, Serial string
}

// ErrLogin means the camera refused the request because it wants authentication, ErrLater means a server-side
// fault that says nothing about whether the camera would answer later, and ErrUnsupported means a client or
// unsupported-action SOAP fault indicating the endpoint doesn't answer GetDeviceInformation.
var (
	ErrLogin       = errors.New("the camera wants a login")
	ErrLater       = errors.New("the camera can't answer now")
	ErrUnsupported = errors.New("the device doesn't support GetDeviceInformation")
)

var errNoAnswer = errors.New("it isn't an answer of an ONVIF camera")

// Read parses a SOAP 1.2 or SOAP 1.1 response to GetDeviceInformation.
//
// The whole document has to be well-formed SOAP from start to finish before anything in it counts: random XML or HTML
// containing a word like "NotAuthorized" or "<Model>" is never mistaken for a camera or a login refusal.
func Read(b []byte) (*Camera, error) {
	if len(b) == 0 || len(b) > maxInput {
		return nil, errNoAnswer
	}
	b, fromUTF16 := decodeUTF16BOM(b)
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
		if fromUTF16 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(label)), "utf-16") {
			return r, nil
		}
		return charset.NewReaderLabel(label, r)
	}

	var (
		soapNS     string // SOAP 1.2 or SOAP 1.1 namespace of the root Envelope
		sawRoot    bool
		inBody     bool
		inResp     bool
		inFault    bool
		inCode     bool // SOAP 1.2 Fault/Code (and any nested Subcode)
		field      string
		seenFields uint8  // bitmask of already-read fields (first occurrence wins)
		faultCap   string // "code", "subcode", or "faultcode"
		faultDepth int    // stack length of the element whose direct text is captured
		cam        Camera
		gotResp    bool
		gotFault   bool

		faultCode   string
		subcodes    []string
		faultCode11 string

		stack  []xml.Name
		tokens int
	)
	fieldBit := func(name string) uint8 {
		switch name {
		case "Manufacturer":
			return 1
		case "Model":
			return 2
		case "FirmwareVersion":
			return 4
		case "SerialNumber":
			return 8
		}
		return 0
	}

	for {
		tokens++
		if tokens > maxTokens {
			return nil, errNoAnswer
		}
		tok, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, errNoAnswer
		}
		switch t := tok.(type) {
		case xml.Directive:
			// Reject <!DOCTYPE ...> or entity declarations outright.
			return nil, errNoAnswer
		case xml.StartElement:
			if len(stack) >= maxDepth || len(t.Name.Local) > maxName || len(t.Name.Space) > maxName {
				return nil, errNoAnswer
			}
			depth := len(stack)
			stack = append(stack, t.Name)
			switch depth {
			case 0:
				if sawRoot || t.Name.Local != "Envelope" || (t.Name.Space != nsSOAP12 && t.Name.Space != nsSOAP11) {
					return nil, errNoAnswer
				}
				sawRoot, soapNS = true, t.Name.Space
			case 1:
				if t.Name.Local == "Body" && t.Name.Space == soapNS {
					inBody = true
				}
			case 2:
				if !inBody {
					continue
				}
				switch {
				case t.Name.Local == "GetDeviceInformationResponse" && t.Name.Space == nsDevice:
					inResp, gotResp = true, true
				case t.Name.Local == "Fault" && t.Name.Space == soapNS:
					inFault, gotFault = true, true
				}
			case 3:
				if inResp && (t.Name.Space == nsDevice || t.Name.Space == "") {
					if bit := fieldBit(t.Name.Local); bit != 0 && seenFields&bit == 0 {
						field = t.Name.Local
					}
				} else if inFault {
					switch {
					case soapNS == nsSOAP12 && t.Name.Local == "Code" && t.Name.Space == soapNS:
						inCode = true
					case soapNS == nsSOAP11 && t.Name.Local == "faultcode" && (t.Name.Space == "" || t.Name.Space == soapNS):
						faultCap, faultDepth = "faultcode", len(stack)
					}
				}
			default:
				if inCode && t.Name.Space == soapNS && t.Name.Local == "Value" {
					parent := stack[depth-1]
					switch {
					case depth == 4 && parent.Local == "Code" && parent.Space == soapNS:
						faultCap, faultDepth = "code", len(stack)
					case parent.Local == "Subcode" && parent.Space == soapNS:
						// Ensure every element between Code (depth 3) and this Value is Subcode.
						allSub := true
						for i := 4; i < depth; i++ {
							if stack[i].Local != "Subcode" || stack[i].Space != soapNS {
								allSub = false
								break
							}
						}
						if allSub && len(subcodes) < 16 {
							faultCap, faultDepth = "subcode", len(stack)
							subcodes = append(subcodes, "")
						}
					}
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errNoAnswer
			}
			depth := len(stack) - 1
			stack = stack[:depth]
			switch depth {
			case 1:
				inBody = false
			case 2:
				inResp, inFault = false, false
			case 3:
				if field != "" {
					seenFields |= fieldBit(field)
					field = ""
				}
				inCode = false
				if faultCap == "faultcode" {
					faultCap, faultDepth = "", 0
				}
			default:
				if (faultCap == "code" || faultCap == "subcode") && depth == faultDepth-1 {
					faultCap, faultDepth = "", 0
				}
			}
		case xml.CharData:
			if field != "" && len(stack) == 4 {
				var dst *string
				switch field {
				case "Manufacturer":
					dst = &cam.Maker
				case "Model":
					dst = &cam.Model
				case "FirmwareVersion":
					dst = &cam.Firmware
				case "SerialNumber":
					dst = &cam.Serial
				}
				if dst != nil {
					appendBounded(dst, t, maxField)
				}
			} else if faultCap != "" && len(stack) == faultDepth {
				switch faultCap {
				case "code":
					appendBounded(&faultCode, t, maxName)
				case "subcode":
					if n := len(subcodes); n > 0 {
						appendBounded(&subcodes[n-1], t, maxName)
					}
				case "faultcode":
					appendBounded(&faultCode11, t, maxName)
				}
			}
		}
	}
	if !sawRoot || len(stack) != 0 {
		return nil, errNoAnswer
	}
	if gotFault {
		return nil, classifyFault(soapNS, faultCode, subcodes, faultCode11)
	}
	if !gotResp {
		return nil, errNoAnswer
	}
	cam.Maker = strings.TrimSpace(cam.Maker)
	cam.Model = strings.TrimSpace(cam.Model)
	cam.Firmware = strings.TrimSpace(cam.Firmware)
	cam.Serial = strings.TrimSpace(cam.Serial)
	if cam.Maker == "" && cam.Model == "" && cam.Firmware == "" && cam.Serial == "" {
		return nil, errNoAnswer
	}
	return &cam, nil
}

func decodeUTF16BOM(b []byte) ([]byte, bool) {
	var order binary.ByteOrder
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
		order = binary.LittleEndian
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		order = binary.BigEndian
	default:
		return b, false
	}
	raw := b[2:]
	if len(raw)%2 != 0 {
		raw = raw[:len(raw)-1]
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = order.Uint16(raw[2*i:])
	}
	var out bytes.Buffer
	out.Grow(len(u))
	for _, r := range utf16.Decode(u) {
		out.WriteRune(r)
	}
	return out.Bytes(), true
}

func appendBounded(dst *string, b []byte, limit int) {
	rem := limit - len(*dst)
	if rem <= 0 || len(b) == 0 {
		return
	}
	if len(b) > rem {
		b = b[:rem]
	}
	if !utf8.Valid(b) {
		b = bytes.ToValidUTF8(b, nil)
	}
	*dst += string(b)
}

func localOf(qname string) string {
	qname = strings.TrimSpace(qname)
	if _, after, ok := strings.Cut(qname, ":"); ok {
		return after
	}
	return qname
}

func classifyFault(soapNS, code string, subcodes []string, faultCode11 string) error {
	isAuth := func(name string) bool {
		switch localOf(name) {
		case "NotAuthorized", "FailedAuthentication", "InvalidSecurity", "InvalidSecurityToken":
			return true
		}
		return false
	}
	if soapNS == nsSOAP12 {
		for _, sc := range subcodes {
			if isAuth(sc) {
				return ErrLogin
			}
		}
		for _, sc := range subcodes {
			if localOf(sc) == "ActionNotSupported" {
				return ErrUnsupported
			}
		}
		switch localOf(code) {
		case "Sender":
			return ErrUnsupported
		case "Receiver":
			return ErrLater
		}
		return errNoAnswer
	}
	if isAuth(faultCode11) {
		return ErrLogin
	}
	switch localOf(faultCode11) {
	case "Client", "ActionNotSupported":
		return ErrUnsupported
	case "Server":
		return ErrLater
	}
	return errNoAnswer
}
