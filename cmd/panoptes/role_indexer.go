package main

import "github.com/melonsmasher/panoptes/internal/indexer"

func init() { registry.Register(indexer.Role()) }
