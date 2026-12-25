// Package roles runs the central services. They ship as one binary, and each is a role in
// it: an area registers its role in its own file, and a process runs all of them or a
// chosen few.
//
// A role gets what it needs from an Env while it's being set up. Shared connections are
// opened when the first role asks, and settings are read when a role reads them, so a
// process only ever loads the keys that its own roles use.
package roles

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// RunFunc does a role's work until ctx is cancelled, then finishes up and returns nil. It
// has to ride out failures of Postgres, NATS and everything else it talks to: if it returns
// before ctx is cancelled, the whole process stops.
type RunFunc func(ctx context.Context) error

// Role is one of the central services.
type Role struct {
	// Name selects the role with --roles. Lowercase letters, digits and dashes.
	Name string
	// Summary says what it does, for the help text.
	Summary string
	// OptIn leaves the role out unless it's asked for by name. It's for work that's merged
	// before it's ready to run everywhere.
	OptIn bool
	// Setup reads the role's settings and builds it. Every role is set up before any runs,
	// so that a mistake in the configuration stops the process right away. It must not
	// wait for anything: neither Postgres nor NATS need be reachable yet.
	Setup func(env *Env) (RunFunc, error)
}

// Registry holds the roles a binary has. The zero value is empty and ready to use.
type Registry struct {
	roles map[string]Role
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// Register adds a role. It's called from init functions, so it panics on a mistake.
func (r *Registry) Register(role Role) {
	switch _, taken := r.roles[role.Name]; {
	case !validName.MatchString(role.Name):
		panic(fmt.Sprintf("roles: bad role name %q", role.Name))
	case taken:
		panic(fmt.Sprintf("roles: role %q is registered twice", role.Name))
	case role.Setup == nil:
		panic(fmt.Sprintf("roles: role %q has no Setup", role.Name))
	}
	if r.roles == nil {
		r.roles = map[string]Role{}
	}
	r.roles[role.Name] = role
}

// All returns every role, by name.
func (r *Registry) All() []Role {
	all := make([]Role, 0, len(r.roles))
	for _, role := range r.roles {
		all = append(all, role)
	}
	slices.SortFunc(all, func(a, b Role) int { return strings.Compare(a.Name, b.Name) })
	return all
}

// Select returns the roles with these names. With no names, it returns every role that
// isn't OptIn.
func (r *Registry) Select(names []string) ([]Role, error) {
	var selected []Role
	var known, unknown []string
	for _, role := range r.All() {
		known = append(known, role.Name)
		if slices.Contains(names, role.Name) || (len(names) == 0 && !role.OptIn) {
			selected = append(selected, role)
		}
	}
	for _, name := range names {
		if !slices.Contains(known, name) {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown roles: %s (this binary has: %s)",
			strings.Join(unknown, ", "), strings.Join(known, ", "))
	}
	if len(selected) == 0 {
		return nil, errors.New("there are no roles to run")
	}
	return selected, nil
}
