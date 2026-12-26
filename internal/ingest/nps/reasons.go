package nps

import "github.com/melonsmasher/panoptes/internal/ingest/refusals"

// reasons are the codes that NPS gives in event 6273, by what they mean for whoever was refused. Those from Microsoft's "NPS Reason Codes"
// that aren't here, and those that Microsoft adds later, are "other" and keep their number.
var reasons = map[refusals.Reason][]int{
	// 16 is also for an account that there isn't: "Either the user name provided does not match an existing user account or the password
	// was incorrect."
	refusals.WrongPassword: {16},
	// 17: they couldn't change it. Nobody is asked to before it has expired.
	refusals.PasswordExpired: {17, 33, 72},
	refusals.AccountLocked:   {36, 64},
	refusals.AccountDisabled: {34, 35},
	// 7 is a domain that there isn't.
	refusals.NoAccount: {7, 8},
	// Hours and restrictions of the account, and what it says about dial-in: not at all, or not from there.
	refusals.NotPermitted: {37, 38, 65, 67},
	// Of those for networks, and of those for requests.
	refusals.NoPolicy: {48, 49},
	// A policy's hours, where they came to, and how.
	refusals.NotAllowed: {68, 69, 70},
	// Revoked, or nobody could find out; expired, or a clock is wrong; not trusted; for something else; not this account's.
	refusals.Certificate: {
		73, 256, 257, 258, 259, 264, 265, 267, 268, 272, 278, 279, 280, 281, 282, 283, 284, 285, 286, 287, 288, 289, 290, 291, 292, 293, 294, 295,
		296, 297, 298, 300,
	},
	refusals.Method: {18, 19, 20, 22, 66, 269, 270},
	// NPS itself, no domain controller, no global catalog, accounting, or a server that it passes them on to.
	refusals.CouldNotCheck: {1, 2, 4, 5, 6, 10, 32, 80, 113, 116, 117, 261, 271},
}

// noDomain and noAccount are what NPS says if there's no such domain as the one in the name, or nobody of that name in it.
const noDomain, noAccount = 7, 8

var reasonOf = func() map[int]refusals.Reason {
	all := map[int]refusals.Reason{}
	for reason, codes := range reasons {
		for _, code := range codes {
			all[code] = reason
		}
	}
	return all
}()

// why turns NPS's code into a reason. The number is only there for one that isn't in the list: 0 if NPS, or a script from before, didn't say.
func why(code int) (refusals.Reason, int) {
	if reason, ok := reasonOf[code]; ok {
		return reason, 0
	}
	return refusals.Other, min(max(code, 0), 1<<20)
}
