package match

// Updating reports whether the golden files are to be written.
func Updating() bool { return *update }

// SameRules is for golden files of tests from outside.
var SameRules = sameRules
