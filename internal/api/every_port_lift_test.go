package api

import scanning "github.com/melonsmasher/panoptes/internal/results"

// The tests go through all of it, whether this version has it or not. For those of a version without it, there's Config.noEveryPort.
func init() { scanning.LiftForTests() }
