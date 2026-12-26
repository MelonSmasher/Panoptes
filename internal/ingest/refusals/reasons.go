// Package refusals has what's known of people and devices that weren't let into the network: when, where, how often and why.
//
// It doesn't matter which server said no. Whoever imports the records of one (see package nps) turns its reasons into these.
package refusals

// Reason is why somebody was refused. It's written the same everywhere: in the database, in the api and in searches.
type Reason string

// The reasons.
const (
	// WrongPassword is also for a name that there isn't, if the server doesn't tell these two apart.
	WrongPassword   Reason = "wrong password"
	PasswordExpired Reason = "password expired"
	AccountLocked   Reason = "account locked"
	// AccountDisabled is also for an account that has expired.
	AccountDisabled Reason = "account disabled"
	NoAccount       Reason = "no such account"
	// NotPermitted is for an account that the directory doesn't permit that, whatever the server's policies say.
	NotPermitted Reason = "account not permitted"
	// NoPolicy is for whoever none of the server's policies fits, such as somebody who isn't in the right group.
	NoPolicy Reason = "no policy fits"
	// NotAllowed is for whoever a policy fits that doesn't allow it at that time, there or on that kind of network. Until these three were
	// told apart, it was for all of them.
	NotAllowed Reason = "not allowed"
	// Certificate is for one that has expired or was revoked, that nobody trusts, or that's for something else.
	Certificate Reason = "certificate not accepted"
	Method      Reason = "method not accepted"
	// CouldNotCheck says nothing about whoever was refused: the server had nobody to ask.
	CouldNotCheck Reason = "server couldn't check"
	// Other has the server's own number with it, if there is one.
	Other Reason = "other"
)

// Reasons are all of them, in the order to show them.
func Reasons() []Reason {
	return []Reason{WrongPassword, PasswordExpired, AccountLocked, AccountDisabled, NoAccount, NotPermitted, NoPolicy, NotAllowed, Certificate, Method, CouldNotCheck, Other}
}

// Words are the same as text.
func Words() []string {
	var all []string
	for _, r := range Reasons() {
		all = append(all, string(r))
	}
	return all
}

// Guess says that somebody who guesses names or passwords would be refused for this. The others come after a right one, or have
// nothing to do with it.
func (r Reason) Guess() bool { return r == WrongPassword || r == NoAccount || r == AccountLocked }

// Kind is who was refused.
type Kind string

// The kinds.
const (
	// Person is an account that's known: somebody has been let in with it, or the server has found it in its directory.
	Person Kind = "person"
	// Unknown is any other name. What it was isn't kept anywhere, because people type their password there by mistake.
	Unknown Kind = "unknown"
	// Computer is a device that introduced itself, and nobody who sat there. A laptop does that at its login screen.
	Computer Kind = "computer"
)
