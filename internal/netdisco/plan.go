package netdisco

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/api"
)

// plan is what's to be taken over.
type plan struct {
	config   *config
	switches []api.ImportedSwitch
	// with has the credential for each of them, or nil.
	with []*credential
	// untold is whether the list says which credential a device takes, and a rule of the configuration that
	// this can't check might say something else.
	untold []bool
	// unsure is whether NetDisco may have been told to leave a device alone. It's in NetDisco's list,
	// so that's no reason not to add it, but people should know.
	unsure []bool
}

// newPlan finds out what's to be taken over, unless ctx ends first.
func newPlan(ctx context.Context, c *config, devices []*device) (*plan, error) {
	p := &plan{config: c}
	steps := c.steps
	for _, d := range devices {
		if ctx.Err() != nil {
			return nil, errors.New("it took too long to find out which device takes which credential; split the list")
		}
		m := &matcher{address: d.address, groups: c.groups, known: map[string]verdict{}, steps: &steps}
		if own := c.own; d.number != "" {
			m.steps = &own
		}
		sw := api.ImportedSwitch{Address: d.address, Name: d.name, Problem: d.problem}
		wanted := yes
		var cr *credential
		if sw.Problem == "" {
			wanted = min(m.allowed(c.settings["devices_only"], c.settings["devices_no"]), m.allowed(c.settings["discover_only"], c.settings["discover_no"]))
			if wanted == no {
				sw.Problem = "the configuration tells NetDisco to leave it alone"
			} else {
				cr, sw.Port, sw.Problem = c.choose(m, d)
			}
		}
		if cr != nil {
			sw.Access = cr.access
		}
		untold := cr != nil && d.number != "" && m.allowed(cr.only, cr.no) == maybe
		p.switches, p.with, p.unsure, p.untold = append(p.switches, sw), append(p.with, cr), append(p.unsure, wanted == maybe), append(p.untold, untold)
	}
	return p, nil
}

const (
	chooseOne = "put its number, such as 1, into the column number"
	tooMany   = "the configuration has too many rules to tell which credential it takes; " + chooseOne
)

// choose returns the credential that NetDisco reads a device with, and the port, or why that can't be
// told. A password must not go to a device that it isn't for, so nothing here is a guess.
func (c *config) choose(m *matcher, d *device) (*credential, uint32, string) {
	var cr *credential
	problem := ""
	named := func(cr *credential) bool { return cr.tag == d.credential }
	switch {
	case d.number != "":
		if cr = c.numbered(d.number); cr == nil {
			problem = "the configuration has no credential with the number that's in the list; " + chooseOne
		} else if m.allowed(cr.only, cr.no) == no {
			// The list can come from somebody else than the configuration.
			problem = fmt.Sprintf("the list says that it takes #%d, and by the rules in the configuration, that one isn't for it; if it is, change the rule", cr.number)
			cr = nil
		}
	case d.credential == "":
		cr, problem = c.untold(m, d)
	case slices.ContainsFunc(c.credentials, func(cr *credential) bool { return cr.reads && named(cr) }):
		cr, problem = c.named(m, named)
	default:
		problem = "the configuration doesn't have the credential that's in the list; " + chooseOne
	}
	if cr != nil && cr.problem != "" {
		problem = fmt.Sprintf("its credential is #%d, and %s", cr.number, cr.problem)
	}
	port, sure := c.port(m)
	switch {
	case *m.steps <= 0 && d.number != "":
		problem = "the configuration has too many rules to tell whether the credential that the list says is for it"
	case *m.steps <= 0:
		problem = tooMany
	case problem == "" && !sure:
		problem = "NetDisco may read it at another port, by a rule of snmp_remoteport that this can't check; name its address there instead"
	}
	if problem != "" {
		return nil, 0, problem
	}
	return cr, port, ""
}

// untold returns the credential for a device that NetDisco doesn't name one for, if there's exactly one
// that it can be.
func (c *config) untold(m *matcher, d *device) (*credential, string) {
	version := d.version
	for i, name := range []string{"snmpforce_v3", "snmpforce_v2", "snmpforce_v1"} { // in NetDisco's order
		v := m.matches(c.settings[name])
		if v == no {
			continue
		}
		version = 0 // unknown
		if v == yes {
			version = 3 - i
		}
		break
	}
	if version == 1 {
		return nil, "NetDisco reads it with SNMPv1, and Panoptes takes SNMPv2c or SNMPv3"
	}
	fit, sure := c.fit(m, func(cr *credential) bool {
		return version != 2 && cr.access.GetUser() != nil || version != 3 && cr.access.GetCommunity() != nil
	})
	switch {
	case len(fit) == 0:
		return nil, "the configuration has no credential for it"
	case len(fit) > 1:
		return nil, "NetDisco doesn't say which credential it takes, and these could be it: " + numbers(fit) + "; " + chooseOne
	case !sure:
		return nil, fmt.Sprintf("NetDisco doesn't say which credential it takes, and this can't tell whether #%d is for it, by a rule that isn't an address; %s", fit[0].number, chooseOne)
	}
	return fit[0], ""
}

// named returns the credential that NetDisco has read a device with, by its tag. Several can have the
// same one.
func (c *config) named(m *matcher, is func(*credential) bool) (*credential, string) {
	fit, _ := c.fit(m, is) // it has worked, so a rule that can't be checked is no reason for doubt
	switch len(fit) {
	case 0:
		return nil, "the credential that's in the list isn't for this device any more, by the rules in the configuration; " + chooseOne
	case 1:
		return fit[0], ""
	}
	return nil, "there are several credentials with the name that's in the list, and these could be it: " + numbers(fit) + "; " + chooseOne
}

// fit returns the credentials for reading that can be for a device, and whether the first one certainly
// is. Those that say the same count as one.
func (c *config) fit(m *matcher, is func(*credential) bool) (fit []*credential, sure bool) {
	best := no
	at := map[int]int{} // where a credential is in fit, by the first one that says the same
	for _, cr := range c.credentials {
		if !cr.reads || !is(cr) {
			continue
		}
		v := m.allowed(cr.only, cr.no)
		if v == no {
			continue
		}
		i, known := at[cr.same]
		if !known {
			i, at[cr.same] = len(fit), len(fit)
			fit = append(fit, cr)
		}
		if i == 0 {
			best = max(best, v)
		}
	}
	return fit, best == yes
}

func numbers(list []*credential) string {
	var out []string
	for _, cr := range list[:min(len(list), 10)] {
		out = append(out, "#"+strconv.Itoa(cr.number))
	}
	return strings.Join(out, ", ")
}

func (c *config) numbered(number string) *credential {
	for _, cr := range c.credentials {
		if number == strconv.Itoa(cr.number) {
			return cr
		}
	}
	return nil
}

// port returns the port for a device, or 0 for the usual one, and whether that's certain. NetDisco
// takes any port whose rules match.
func (c *config) port(m *matcher) (port uint32, sure bool) {
	for _, p := range c.ports {
		switch m.matches(p.acl) {
		case maybe:
			return 0, false
		case yes:
			if port != 0 {
				return 0, false
			}
			port = p.port
		}
	}
	return port, true
}
