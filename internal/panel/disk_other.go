//go:build !unix

package panel

func diskFree(path string) (free, total uint64) { return 0, 0 }
