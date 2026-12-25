// Package snmp reads switches, routers and access points over SNMP, and turns their tables
// into the rows of the contract's snmp_* methods.
//
// The eye's runtime drives it through a Poller, which reads each device on its own schedule. It
// passes in the config (Apply), says when a sweep has finished (AfterSweep), and gets
// snapshots back. The package knows nothing about the bus or enrollment, and it keeps nothing
// on disk.
//
// It decodes and doesn't interpret: which ports are uplinks, which addresses matter and what
// a neighbor cache proves is decided centrally, from whole snapshots, and package rules helps
// with that. A run always ends in a
// snapshot. If it couldn't read everything, for whatever reason, the snapshot says that it's
// incomplete and why, and still has the rows that were read.
//
// Three promises hold for everything in here:
//   - It only reads. Nothing in it can send a SET.
//   - A device is asked one question at a time, and no more than it can answer.
//   - Credentials never show up in a log, an error or a snapshot.
//
// How devices really behave, and which tables to try in which order, comes from SNMP::Info
// (https://github.com/netdisco/snmp-info), which has the experience of twenty years. No code
// was copied from it. It's Copyright (c) 2003-2016 Max Baker and SNMP::Info Developers, and
// Copyright (c) 2002,2003 Regents of the University of California, under the BSD-3-Clause
// license.
//
// Tests run against the simulated agent in package snmptest.
package snmp
