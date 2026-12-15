//go:build windows

package main

import (
	"context"
	"errors"

	"golang.org/x/sys/windows/svc"
)

type windowsServiceHost struct {
	run func(context.Context) error
}

func runInWindowsService(run func(context.Context) error) error {
	return svc.Run("usenexus", windowsServiceHost{run: run})
}

func (host windowsServiceHost) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	completed := make(chan error, 1)
	statuses <- svc.Status{State: svc.StartPending}
	go func() { completed <- host.run(ctx) }()
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			if request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				statuses <- svc.Status{State: svc.StopPending}
				cancel()
				if err := <-completed; err != nil && !errors.Is(err, context.Canceled) {
					return false, 1
				}
				return false, 0
			}
		case err := <-completed:
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
