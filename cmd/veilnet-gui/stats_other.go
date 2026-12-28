//go:build !linux && !windows

package main

func readInterfaceStats(string) (rx, tx uint64, ok bool) { return 0, 0, false }
