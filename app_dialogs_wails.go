//go:build desktop || dev

package main

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func openLocalFile(ctx context.Context, title string, filters ...dialogFilter) (string, error) {
	opts := runtime.OpenDialogOptions{Title: title}
	for _, filter := range filters {
		opts.Filters = append(opts.Filters, runtime.FileFilter{DisplayName: filter.name, Pattern: filter.pattern})
	}
	return runtime.OpenFileDialog(ctx, opts)
}

func saveLocalFile(ctx context.Context, title, filename string) (string, error) {
	return runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{Title: title, DefaultFilename: filename})
}
