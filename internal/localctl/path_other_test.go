//go:build !linux && !darwin

package localctl

func socketPathOf(string) string { return "" }
