// Package fixtures is the shared fixture bank: synthetic or public packet captures, SNMP
// walks and protobuf snapshots that many packages test against.
//
// Everything here is embedded, so a change to any fixture changes this package and
// invalidates the cached results of every test that imports it.
//
// Nothing from a real network goes in here unless it has been anonymized first. Raw
// captures and walks stay outside the repository.
package fixtures

import (
	"embed"
	"io/fs"
)

//go:embed all:data
var data embed.FS

// FS returns the fixture bank, rooted at its data directory.
func FS() fs.FS {
	sub, err := fs.Sub(data, "data")
	if err != nil {
		panic(err) // the embedded directory always exists
	}
	return sub
}

// Read returns the contents of one fixture, by its path inside the bank.
func Read(name string) ([]byte, error) {
	return fs.ReadFile(FS(), name)
}
