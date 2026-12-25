package feed

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// KEV is CISA's catalog of vulnerabilities that are known to be exploited.
type KEV struct {
	Version  string    `json:"version"`
	Released time.Time `json:"released"`
	Entries  []Exploit `json:"entries"`
}

// Exploit is an entry in the catalog.
type Exploit struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Added time.Time `json:"added"` // a date
	// Due is when agencies have to be done with it, a date. Zero: there's none.
	Due    time.Time `json:"due,omitzero"`
	Action string    `json:"action"` // what CISA says to do
	// Ransomware is whether it's known to be used for that.
	Ransomware bool `json:"ransomware"`
}

// ReadKEV reads the catalog as CISA publishes it, in JSON.
func ReadKEV(r io.Reader) (*KEV, error) {
	var raw struct {
		Version  string    `json:"catalogVersion"`
		Released time.Time `json:"dateReleased"`
		Count    *int      `json:"count"`
		Entries  []struct {
			ID         string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Due        string `json:"dueDate"`
			Action     string `json:"requiredAction"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	d := json.NewDecoder(r)
	if err := d.Decode(&raw); err != nil {
		return nil, fmt.Errorf("feed: the KEV catalog: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("feed: the KEV catalog goes on after its end")
	}
	if raw.Count == nil || *raw.Count != len(raw.Entries) || len(raw.Entries) == 0 {
		return nil, fmt.Errorf("feed: the KEV catalog has %d entries, which isn't what it says", len(raw.Entries))
	}
	k := &KEV{Version: clean(raw.Version, 40), Released: raw.Released.UTC()}
	for _, e := range raw.Entries {
		x := Exploit{
			ID: strings.TrimSpace(e.ID), Name: clean(e.Name, maxText), Action: clean(e.Action, maxText),
			Ransomware: strings.EqualFold(strings.TrimSpace(e.Ransomware), "Known"),
		}
		var err error
		if x.Added, err = time.Parse(time.DateOnly, e.Added); err != nil {
			return nil, fmt.Errorf("feed: the KEV catalog: %.40q was added on %.40q", e.ID, e.Added)
		}
		if e.Due != "" {
			if x.Due, err = time.Parse(time.DateOnly, e.Due); err != nil {
				return nil, fmt.Errorf("feed: the KEV catalog: %.40q is due on %.40q", e.ID, e.Due)
			}
		}
		k.Entries = append(k.Entries, x)
	}
	return k, k.Check()
}

// Check reports what's wrong with a catalog.
func (k *KEV) Check() error {
	if k.Version == "" || k.Released.IsZero() || len(k.Entries) == 0 {
		return errors.New("feed: the KEV catalog has no version, date or entries")
	}
	seen := map[string]bool{}
	for _, e := range k.Entries {
		if !validID.MatchString(e.ID) || seen[e.ID] {
			return fmt.Errorf("feed: the KEV catalog has the ID %.40q, which is bad or there twice", e.ID)
		}
		seen[e.ID] = true
		if e.Added.IsZero() || clean(e.Name, maxText) != e.Name || clean(e.Action, maxText) != e.Action {
			return fmt.Errorf("feed: the KEV catalog has a bad entry for %s", e.ID)
		}
	}
	return nil
}

// EPSS is one day's scores.
type EPSS struct {
	// Model is the version of the model that made them. Another model changes many at once.
	Model  string
	Day    time.Time
	Scores []Probability
}

// Probability is a CVE's score.
type Probability struct {
	ID string
	// Score is how likely it is to be exploited in the next 30 days, from 0 to 1. Percentile is
	// how many of the others score no higher.
	Score, Percentile float32
}

const (
	maxScores = 5_000_000
	maxLine   = 1000
)

// ReadEPSS reads the scores as FIRST publishes them, in CSV with a comment on top. It has been
// decompressed already.
func ReadEPSS(r io.Reader) (*EPSS, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, maxLine), maxLine)
	next := func() (string, bool) {
		if !lines.Scan() {
			return "", false
		}
		return strings.TrimRight(lines.Text(), "\r"), true
	}
	bad := func(what string, line string) (*EPSS, error) {
		if err := lines.Err(); err != nil {
			return nil, fmt.Errorf("feed: the EPSS scores: %w", err)
		}
		return nil, fmt.Errorf("feed: the EPSS scores have %s: %.80q", what, line)
	}
	e := &EPSS{}
	top, _ := next()
	for _, item := range strings.Split(strings.TrimPrefix(top, "#"), ",") {
		key, value, _ := strings.Cut(item, ":")
		switch key {
		case "model_version":
			e.Model = clean(value, 40)
		case "score_date":
			for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700", time.DateOnly} {
				if at, err := time.Parse(layout, value); err == nil {
					e.Day = at.UTC()
				}
			}
		}
	}
	if !strings.HasPrefix(top, "#") || e.Model == "" || e.Day.IsZero() {
		return bad("no model or date on top", top)
	}
	if columns, _ := next(); columns != "cve,epss,percentile" {
		return bad("other columns", columns)
	}
	for {
		line, ok := next()
		if !ok {
			break
		}
		fields := strings.Split(line, ",")
		if len(fields) != 3 || len(e.Scores) == maxScores {
			return bad("a bad line", line)
		}
		score, err1 := strconv.ParseFloat(fields[1], 32)
		percentile, err2 := strconv.ParseFloat(fields[2], 32)
		if err1 != nil || err2 != nil {
			return bad("a bad line", line)
		}
		e.Scores = append(e.Scores, Probability{fields[0], float32(score), float32(percentile)})
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("feed: the EPSS scores: %w", err)
	}
	return e, e.Check()
}

// Check reports what's wrong with a day's scores.
func (e *EPSS) Check() error {
	if e.Model == "" || e.Day.IsZero() || len(e.Scores) == 0 {
		return errors.New("feed: there are no EPSS scores, or no model or date for them")
	}
	seen := make(map[string]bool, len(e.Scores))
	for _, s := range e.Scores {
		in := func(v float32) bool { return v >= 0 && v <= 1 } // not a NaN either
		if !validID.MatchString(s.ID) || seen[s.ID] || !in(s.Score) || !in(s.Percentile) {
			return fmt.Errorf("feed: the EPSS scores have a bad one, or a second one, for %.40q", s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}
