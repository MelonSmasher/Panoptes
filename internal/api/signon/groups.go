package signon

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// Groups are what a provider says in its ID token about the groups or roles that somebody has there. Unlike a directory, it
// can't be asked again: whatever isn't in the token isn't known. So the difference between "none" and "it doesn't say" counts.
type Groups struct {
	// Known means that Names is all of them, also if there are none.
	Known bool
	Names []string
	// Missing means that the claim isn't there at all.
	Missing bool
}

const (
	// maxGroups is how many groups somebody can have, and maxGroup how long the name or the ID of one can be.
	maxGroups, maxGroup = 1000, 300
	// maxClaims is how many names of claims a test shows.
	maxClaims = 60
)

var (
	// ErrTooMany means that somebody is in so many groups that the provider left them out. That's never "none".
	ErrTooMany = errors.New("the provider left out which groups somebody is in, because there are too many")
	// ErrDomain means that somebody has an account at the provider, and not in the domain that people here are from.
	ErrDomain = errors.New("they aren't in the domain that people here are from")
)

// groupsIn reads the claim with somebody's groups.
func (c *Config) groupsIn(claims map[string]json.RawMessage) (Groups, error) {
	if c.GroupsClaim == "" {
		return Groups{}, nil
	}
	// This comes first. Above 200 groups, Entra ID leaves the claim out, and says so in one of these ways. What's in the place of
	// the list then could be taken for a group. That only says something about groups, and nothing about app roles.
	// https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference#groups-overage-claim
	var elsewhere map[string]json.RawMessage
	_ = json.Unmarshal(claims["_claim_names"], &elsewhere)
	var has yesOrNo
	_ = json.Unmarshal(claims["hasgroups"], &has)
	if _, ok := elsewhere[c.GroupsClaim]; ok || bool(has) && c.GroupsClaim == "groups" {
		return Groups{}, ErrTooMany
	}
	raw, ok := claims[c.GroupsClaim]
	if !ok || string(raw) == "null" {
		return Groups{Known: c.NoneIfMissing, Missing: true}, nil
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		// Some leave the list out if there's only one.
		var one string
		if err := json.Unmarshal(raw, &one); err != nil {
			return Groups{}, errors.New("the claim with somebody's groups isn't a list of names")
		}
		names = []string{one}
	}
	if len(names) > maxGroups {
		return Groups{}, ErrTooMany
	}
	if slices.ContainsFunc(names, func(s string) bool { return s == "" || !fits(s, maxGroup) }) {
		return Groups{}, errors.New("the claim with somebody's groups has something in it that isn't the name of a group")
	}
	slices.Sort(names)
	return Groups{Known: true, Names: slices.Compact(names)}, nil
}

// inDomain makes sure that somebody is from the domain that the settings ask for. What the browser is sent with only changes
// what the provider shows: https://developers.google.com/identity/openid-connect/openid-connect
func (c *Config) inDomain(claims map[string]json.RawMessage) error {
	if c.Domain == "" {
		return nil
	}
	var domain string
	if err := json.Unmarshal(claims["hd"], &domain); err != nil || !strings.EqualFold(domain, c.Domain) {
		return ErrDomain
	}
	return nil
}

// claimNames are the names of all claims, for whoever has to find the one with the groups. What's in them isn't shown.
func claimNames(claims map[string]json.RawMessage) []string {
	var names []string
	for name := range claims {
		if name = line(name, 80); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names[:min(len(names), maxClaims)]
}
