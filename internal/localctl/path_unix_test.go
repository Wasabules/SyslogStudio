//go:build linux || darwin

package localctl

func socketPathOf(dir string) string { return socketPath(dir) }
