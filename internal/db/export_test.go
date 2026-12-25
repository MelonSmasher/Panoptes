package db

// For the tests in db_test, which can't be in this package: dbtest imports it.
var (
	NewProvider       = newProvider
	ScramVerifier     = scramVerifier
	ScramVerifierWith = scramVerifierWith
)
