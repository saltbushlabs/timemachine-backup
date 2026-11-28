package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}

func TestSupervisorStopDuringBackoff(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")

	sup := newSupervisor()
	sup.start("failing", "sh", "-c", `touch "$1"; exit 1`, "_", marker)

	waitForCondition(t, 2*time.Second, "failing child to exit into backoff", func() bool {
		_, err := os.Stat(marker)
		return err == nil && !sup.healthy()
	})
	// Allow loop to enter the backoff select after clearing s.procs.
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	sup.stop()
	elapsed := time.Since(start)

	if elapsed >= 500*time.Millisecond {
		t.Fatalf("stop() took %s while child was in backoff; want < 500ms", elapsed)
	}
}

func TestSupervisorStopIdempotent(t *testing.T) {
	sup := newSupervisor()
	sup.start("worker", "sleep", "60")

	waitForCondition(t, 2*time.Second, "worker to be healthy", sup.healthy)

	// Calling stop concurrently and repeatedly must not panic or hang.
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sup.stop()
		}()
	}
	wg.Wait()

	// Sequential call after shutdown must also succeed immediately.
	start := time.Now()
	sup.stop()
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("repeated stop() took %s; want < 500ms", elapsed)
	}
	if sup.healthy() {
		t.Fatal("expected supervisor to be unhealthy after stop()")
	}
}

func TestSupervisorHealthStatus(t *testing.T) {
	sup := newSupervisor()
	t.Cleanup(sup.stop)

	sup.start("worker", "sleep", "60")
	waitForCondition(t, 2*time.Second, "running child to report healthy", sup.healthy)

	marker := filepath.Join(t.TempDir(), "exited")
	sup.start("failing", "sh", "-c", `touch "$1"; exit 1`, "_", marker)
	waitForCondition(t, 2*time.Second, "down child to report unhealthy", func() bool {
		_, err := os.Stat(marker)
		return err == nil && !sup.healthy()
	})

	sup.stop()
	if sup.healthy() {
		t.Fatal("expected supervisor to be unhealthy after stop()")
	}
}
