package main

import "github.com/andrastuff/sentinel-guard/internal/sink"

func agentDeadman(url string) *sink.Deadman { return &sink.Deadman{URL: url} }
