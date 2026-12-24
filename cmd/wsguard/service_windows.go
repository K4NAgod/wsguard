package main

import (
	"context"
	"log"
	"os"
	"os/signal"

	"golang.org/x/sys/windows/svc"
)

// runService runs up until it is told to stop: by the service manager if that
// started the program, or else by Ctrl-C.
func runService(up func(ctx context.Context, started func()) error) error {
	if is, err := svc.IsWindowsService(); err != nil || !is {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return up(ctx, func() {})
	}
	return svc.Run("wsguard", service(up))
}

type service func(ctx context.Context, started func()) error

func (s service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 30_000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- s(ctx, func() { close(started) }) }()
	for {
		select {
		case <-started:
			started = nil
			status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				started = nil
				status <- svc.Status{State: svc.StopPending, WaitHint: 10_000}
				cancel()
			}
		case err := <-done:
			if err != nil {
				log.Print(err)
				return true, 1 // a failure, so that the service manager restarts it
			}
			return false, 0
		}
	}
}
