//go:build !windows

package main

import "context"

func runInWindowsService(run func(context.Context) error) error { return run(context.Background()) }
