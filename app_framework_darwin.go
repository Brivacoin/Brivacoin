//go:build darwin && (desktop || dev)

// Wails' native macOS file pickers use UTType. Explicit linking also supports
// toolchains without the Apple SDK's automatic framework-linking metadata.
package main

// #cgo LDFLAGS: -framework UniformTypeIdentifiers
import "C"
