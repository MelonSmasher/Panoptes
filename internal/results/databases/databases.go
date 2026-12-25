// Package databases knows which services are databases.
package databases

import (
	"maps"
	"slices"
)

// protocols are the ones that only databases speak, and products the ones that answer over HTTP.
var (
	protocols = []string{"redis", "memcached", "mongodb", "postgresql", "mysql", "mssql"}
	products  = map[string]string{"Elastic": "elasticsearch", "OpenSearch": "opensearch", "CouchDB": "couchdb", "InfluxDB": "influxdb"}
)

// Protocols are the ones that only databases speak, and Products are the products that are databases
// if they answer over HTTP. They're for looking for databases in Postgres.
func Protocols() []string { return slices.Clone(protocols) }

// Products are explained with Protocols.
func Products() []string { return slices.Sorted(maps.Keys(products)) }

// Kind returns what kind of database a service is, or "" if it isn't one. protocol and product are
// what a worker found out about it.
func Kind(protocol, product string) string {
	switch {
	case slices.Contains(protocols, protocol):
		return protocol
	case protocol == "http":
		return products[product]
	}
	return ""
}
