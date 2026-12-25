package netdisco

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/melonsmasher/panoptes/internal/api"
)

// Options are what somebody has asked for.
type Options struct {
	// Apply is the code of the preview that somebody has agreed to. Without one, nothing changes.
	Apply string
	// Eye is the name of the eye that reads what no eye is known to reach.
	Eye string
}

// Adder adds switches. *api.SwitchImport does, and says how.
type Adder interface {
	Run(ctx context.Context, list []api.ImportedSwitch, fallback string, confirm func(results []api.ImportResult, stamp []byte) bool) ([]api.ImportResult, error)
}

// Import reads the archive with the two files, and writes what would happen. If that's what the code
// in the options is for, it happens. Import returns false if something was asked for, and didn't
// happen.
func Import(ctx context.Context, in io.Reader, out io.Writer, o Options, to Adder) (bool, error) {
	configFile, devicesFile, err := readFiles(in)
	if err != nil {
		return false, err
	}
	c, err := parseConfig(configFile)
	if err != nil {
		return false, err
	}
	devices, err := parseDevices(devicesFile)
	if err != nil {
		return false, err
	}
	p, err := newPlan(ctx, c, devices)
	if err != nil {
		return false, err
	}

	var preview []byte
	var code string
	var adding int
	asked := strings.ToUpper(strings.TrimSpace(o.Apply))
	if _, err := to.Run(ctx, p.switches, o.Eye, func(results []api.ImportResult, stamp []byte) bool {
		preview, adding = p.describe(results)
		// While eyes look around for the first time, they see somebody at one more address all the time. And a
		// device can give itself another name whenever it likes. Neither is a reason to ask again.
		for i := range results {
			results[i].Unseen, results[i].Holder = false, ""
		}
		agreed, _ := p.describe(results)
		code = codeFor(agreed, stamp)
		return adding > 0 && asked == code
	}); err != nil {
		return false, err
	}

	var end string
	switch {
	case adding == 0:
		end = "There's nothing to add, so nothing has changed."
	case asked == code:
		end = fmt.Sprintf("Added %s. Their eyes start reading them within a minute: look at Settings > Network gear\n"+
			"in the web UI. Now delete both files wherever you have copies: there are passwords in them.", count(adding))
	default:
		if asked != "" {
			end = "Nothing has been added: the code " + clean(asked, 40) + " is for another preview, so something is\ndifferent now. "
		} else {
			end = "This is only a preview, and nothing has changed. "
		}
		end += fmt.Sprintf("To add %s, run the same command again\nwith this at its end:\n\n  --apply %s", count(adding), code)
	}
	if _, err := fmt.Fprintf(out, "%s%s\n", preview, end); err != nil {
		return false, err
	}
	return asked == "" || adding == 0 || asked == code, nil
}

func count(n int) string {
	if n == 1 {
		return "this device"
	}
	return fmt.Sprintf("these %d devices", n)
}

// codeFor returns what stands for a preview, and for everything that would be done, which the stamp is for.
// Whoever applies it agrees to that, and to nothing else. It's long because the list can come from somebody
// who'd like to have two with the same code: one to show, and one to apply.
func codeFor(preview, stamp []byte) string {
	sum := sha256.Sum256(append(slices.Clone(stamp), preview...)) // every stamp has the same length
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])
}

// describe writes what would become of every device, and returns how many would be added.
func (p *plan) describe(results []api.ImportResult) ([]byte, int) {
	var out bytes.Buffer
	uses, by := map[*credential]int{}, map[api.ImportState][]int{}
	for i, r := range results {
		by[r.State] = append(by[r.State], i)
		if r.State == api.ImportAdded {
			uses[p.with[i]]++
		}
	}

	table := func(title string, rows int, row func(w io.Writer, i int)) {
		if rows == 0 {
			return
		}
		_, _ = fmt.Fprintf(&out, "%s\n", title)
		tw := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
		for i := range rows {
			row(tw, i)
		}
		_ = tw.Flush()
		_, _ = fmt.Fprintln(&out)
	}
	credentials := p.config.credentials
	table("Credentials in the configuration", len(credentials), func(w io.Writer, i int) {
		cr := credentials[i]
		what := fmt.Sprintf("for %d of the devices to add", uses[cr])
		if cr.problem != "" {
			what = "left out: " + cr.problem
		}
		_, _ = fmt.Fprintf(w, "  #%d\t%s\t%s\n", cr.number, p.config.name(cr), what)
	})
	add, there, refused := by[api.ImportAdded], by[api.ImportPresent], by[api.ImportRefused]
	// What's true of most is no reason to look at one of them in particular, so that's only said once.
	unseen, untold := 0, 0
	for _, n := range add {
		if results[n].Unseen {
			unseen++
		}
		if p.untold[n] {
			untold++
		}
	}
	most := func(some int) bool { return 2*some > len(add) }
	// What Panoptes has seen itself comes first.
	var first [3][]int
	var others []int
	doubts := map[int]string{}
	for _, n := range add {
		var why []string
		rank := len(first)
		doubt := func(at int, what string) { why, rank = append(why, what), min(rank, at) }
		if r := results[n]; r.Doubt != "" {
			doubt(0, r.Doubt)
		}
		if results[n].Unseen && !most(unseen) {
			doubt(1, "Panoptes has never seen anybody there")
		}
		if p.untold[n] && !most(untold) {
			doubt(2, "the list says which credential it takes, and this can't check the configuration's rule about that")
		}
		if name := clean(results[n].Holder, 60); name != "" {
			why = append(why, "it's called "+strconv.Quote(name))
		}
		if doubts[n] = strings.Join(why, "; "); rank < len(first) {
			first[rank] = append(first[rank], n)
		} else {
			others = append(others, n)
		}
	}
	look := slices.Concat(first[:]...)
	line := func(n int) string {
		sw := p.switches[n]
		at := sw.Address.String()
		if sw.Port != 0 && sw.Port != 161 {
			at += fmt.Sprintf(" port %d", sw.Port)
		}
		return fmt.Sprintf("  %s\t%s\tread by %s\twith #%d", results[n].Name, at, results[n].Eye, p.with[n].number)
	}
	table(fmt.Sprintf("To add: %d. Look at these first: %d. Whoever is there could learn the credential", len(add), len(look)), len(look), func(w io.Writer, i int) {
		_, _ = fmt.Fprintf(w, "%s\t%s\n", line(look[i]), doubts[look[i]])
	})
	title := fmt.Sprintf("To add: %d", len(add))
	if len(look) > 0 {
		title = fmt.Sprintf("The others to add: %d", len(others))
	}
	table(title, len(others), func(w io.Writer, i int) { _, _ = fmt.Fprintln(w, line(others[i])) })
	if most(unseen) {
		_, _ = fmt.Fprintf(&out, "Panoptes has never seen anybody at %d of these addresses. If you wait until its eyes have looked around,\n"+
			"this can tell you where something else is than a switch or a router.\n\n", unseen)
	}
	if most(untold) {
		_, _ = fmt.Fprintf(&out, "For %d of these, the list says which credential they take, and the configuration's rules about that aren't\n"+
			"about addresses, so this can't check them. Make sure that the list is yours.\n\n", untold)
	}
	var unsure []string
	for _, n := range add {
		if p.unsure[n] {
			unsure = append(unsure, results[n].Name)
		}
	}
	if len(unsure) > 0 {
		more := ""
		if n := len(unsure) - 20; n > 0 {
			unsure, more = unsure[:20], fmt.Sprintf(" and %d more", n)
		}
		_, _ = fmt.Fprintf(&out, "NetDisco may have been told to leave some of them alone, by rules of devices_no, discover_no and the\n"+
			"like that this can't check. If you don't want one, delete its line in the list of devices. It's about\n  %s%s\n\n", strings.Join(unsure, ", "), more)
	}
	table(fmt.Sprintf("There already, and they stay as they are: %d", len(there)), len(there), func(w io.Writer, i int) {
		n := there[i]
		_, _ = fmt.Fprintf(w, "  %s\t%s\n", results[n].Name, p.switches[n].Address)
	})
	table(fmt.Sprintf("Can't be taken over: %d", len(refused)), len(refused), func(w io.Writer, i int) {
		n := refused[i]
		_, _ = fmt.Fprintf(w, "  %s\t%s\t%s\n", results[n].Name, p.switches[n].Address, results[n].Why)
	})
	return out.Bytes(), len(add)
}
