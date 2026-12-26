// Package singlemib describes the standard fields shared by the eye and ingest.
// Tables carry the full index. A scalar has no index and its column is its name.
package singlemib

import (
	"maps"
	"slices"
	"strings"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

type ValueKind uint8

const (
	Number ValueKind = iota + 1
	Text
	OID
)

// Column.OID is dotted decimal without a leading dot. Scalars include .0.
// Table columns exclude the row index, whose length is Object.Width.
type Column struct {
	Name, OID string
	Kind      ValueKind
	Optional  bool
}

type Object struct {
	Kind    cfg.SingleDevice_Kind
	Name    string
	Width   int
	Columns map[string]Column
}

const (
	printer = cfg.SingleDevice_KIND_PRINTER
	storage = cfg.SingleDevice_KIND_STORAGE
	ups     = cfg.SingleDevice_KIND_UPS
)

func column(name, suffix string, kind ValueKind) Column {
	return Column{Name: name, OID: "1.3.6.1.2.1." + suffix, Kind: kind}
}

func optionalColumn(name, suffix string, kind ValueKind) Column {
	return Column{Name: name, OID: "1.3.6.1.2.1." + suffix, Kind: kind, Optional: true}
}

func object(kind cfg.SingleDevice_Kind, name string, width int, columns ...Column) Object {
	o := Object{kind, name, width, make(map[string]Column, len(columns))}
	for _, c := range columns {
		o.Columns[c.Name] = c
	}
	return o
}

func definitions() []Object {
	// RFC 3805, RFC 2790, RFC 1628 and SNMPv2-MIB.
	list := []Object{
		object(printer, "prtMarkerSuppliesTable", 2,
			optionalColumn("prtMarkerSuppliesMarkerIndex", "43.11.1.1.2", Number),
			optionalColumn("prtMarkerSuppliesColorantIndex", "43.11.1.1.3", Number),
			column("prtMarkerSuppliesClass", "43.11.1.1.4", Number),
			column("prtMarkerSuppliesType", "43.11.1.1.5", Number),
			column("prtMarkerSuppliesDescription", "43.11.1.1.6", Text),
			column("prtMarkerSuppliesSupplyUnit", "43.11.1.1.7", Number),
			column("prtMarkerSuppliesMaxCapacity", "43.11.1.1.8", Number),
			column("prtMarkerSuppliesLevel", "43.11.1.1.9", Number),
		),
		object(printer, "prtMarkerColorantTable", 2,
			column("prtMarkerColorantMarkerIndex", "43.12.1.1.2", Number),
			column("prtMarkerColorantValue", "43.12.1.1.4", Text),
		),
		object(printer, "prtMarkerTable", 2,
			column("prtMarkerCounterUnit", "43.10.2.1.3", Number),
			column("prtMarkerLifeCount", "43.10.2.1.4", Number),
		),
		object(printer, "prtGeneralTable", 1,
			column("prtGeneralSerialNumber", "43.5.1.1.17", Text),
		),
		object(storage, "hrStorageTable", 1,
			column("hrStorageIndex", "25.2.3.1.1", Number),
			column("hrStorageType", "25.2.3.1.2", OID),
			column("hrStorageDescr", "25.2.3.1.3", Text),
			column("hrStorageAllocationUnits", "25.2.3.1.4", Number),
			column("hrStorageSize", "25.2.3.1.5", Number),
			column("hrStorageUsed", "25.2.3.1.6", Number),
		),
	}
	for _, c := range []Column{
		column("upsOutputSource", "33.1.4.1.0", Number),
		column("upsBatteryStatus", "33.1.2.1.0", Number),
		column("upsSecondsOnBattery", "33.1.2.2.0", Number),
		column("upsEstimatedMinutesRemaining", "33.1.2.3.0", Number),
		column("upsEstimatedChargeRemaining", "33.1.2.4.0", Number),
	} {
		list = append(list, object(ups, c.Name, 0, c))
	}
	for _, kind := range []cfg.SingleDevice_Kind{printer, storage, ups} {
		for _, c := range []Column{column("hrSystemUptime", "25.1.1.0", Number), column("sysUpTime", "1.3.0", Number)} {
			list = append(list, object(kind, c.Name, 0, c))
		}
	}
	return list
}

// OwnModel and OwnVersion are what a storage box says at a place of its maker's own. Which place that is goes by package makers, so they
// aren't among the Objects. The version has the name of the system in front.
const OwnModel, OwnVersion = "ownModel", "ownVersion"

var objects = definitions()

// Objects returns an independent copy, with uptime listed under each kind.
func Objects() []Object {
	out := slices.Clone(objects)
	for i := range out {
		out[i].Columns = maps.Clone(out[i].Columns)
	}
	return out
}

// OtherDisk is whether a disk by this description is one of the system's own, or of its containers, and not one that people fill.
// The page folds those, and the eye leaves them out where there are too many.
func OtherDisk(label string) bool {
	for _, prefix := range []string{"/dev", "/run", "/proc", "/sys", "/tmp", "/var/lib/docker", "/var/lib/containerd", "/mnt/.ix-apps", "/snap"} {
		if label == prefix || strings.HasPrefix(label, prefix+"/") {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(label, "/mnt/"); ok { // /mnt/POOL/ix-applications, where TrueNAS had its containers before /mnt/.ix-apps
		if _, after, ok := strings.Cut(rest, "/"); ok && (after == "ix-applications" || strings.HasPrefix(after, "ix-applications/")) {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(label, "/volume"); ok {
		if _, after, ok := strings.Cut(rest, "/"); ok {
			return after == "@docker" || strings.HasPrefix(after, "@docker/")
		}
	}
	return false
}
