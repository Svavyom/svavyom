package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"example.invalid/dedicatedcloud/backend/internal/api"
	"example.invalid/dedicatedcloud/backend/internal/operation"
)

func put(t *testing.T, s *operation.MemStore, id string, typ operation.Type, vm string, at time.Time, st operation.Status) {
	t.Helper()
	_, _, err := s.Insert(operation.Operation{ID: id, ProjectID: "default", ResourceKind: operation.KindVM, ResourceID: vm, Type: typ, Status: st, IdempotencyKey: id, RequestedBy: "x", Generation: 1, CreatedAt: at, UpdatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
}

// A VM that was created or started a minute ago and then stops by itself is exactly what vm_stopped_unexpectedly is for; only an operation that asks
// for the VM to be off may explain it (found on the real host: a create in the last ten minutes had hidden the alert).
func TestOnlyOperationsThatAskForAStopExplainAStoppedVM(t *testing.T) {
	now := time.Date(2026, 10, 15, 14, 0, 0, 0, time.UTC)
	s := operation.NewMemStore()
	put(t, s, "op-create", operation.Create, "fresh", now.Add(-2*time.Minute), operation.Succeeded)
	put(t, s, "op-start", operation.Start, "fresh", now.Add(-time.Minute), operation.Succeeded)
	put(t, s, "op-stop", operation.Stop, "asked", now.Add(-time.Minute), operation.Succeeded)
	put(t, s, "op-old", operation.ForceOff, "old", now.Add(-30*time.Minute), operation.Succeeded)
	put(t, s, "op-open", operation.Reboot, "waiting", now.Add(-time.Hour), operation.Running)
	in := alertSources{Ops: s, MaxAttempts: 3, Now: func() time.Time { return now }}.gather(context.Background())
	for vm, want := range map[string]bool{"fresh": false, "asked": true, "old": false, "waiting": true} {
		if in.StoppedByOperation[vm] != want {
			t.Errorf("%s: explained=%v, want %v", vm, in.StoppedByOperation[vm], want)
		}
	}
	if !in.ExhaustedKnown {
		t.Error("the operation store was read")
	}
}

func TestExhaustedOperationsAreThoseOutOfAttempts(t *testing.T) {
	now := time.Now().UTC()
	s := operation.NewMemStore()
	_, _, _ = s.Insert(operation.Operation{ID: "op-a", ProjectID: "default", ResourceKind: operation.KindVM, ResourceID: "stuck", Type: operation.Stop, Status: operation.RetryableFailure, Attempts: 3, IdempotencyKey: "a", RequestedBy: "x", Generation: 1, CreatedAt: now, UpdatedAt: now})
	_, _, _ = s.Insert(operation.Operation{ID: "op-b", ProjectID: "default", ResourceKind: operation.KindVM, ResourceID: "trying", Type: operation.Stop, Status: operation.RetryableFailure, Attempts: 1, IdempotencyKey: "b", RequestedBy: "x", Generation: 1, CreatedAt: now, UpdatedAt: now})
	in := alertSources{Ops: s, MaxAttempts: 3}.gather(context.Background())
	if len(in.ExhaustedOps) != 1 || in.ExhaustedOps[0].ID != "stuck" {
		t.Fatalf("%+v", in.ExhaustedOps)
	}
}

// Every reading of the storage figures starts a helper process that opens a libvirt connection, so one pass of the rules takes one reading (two were seen
// every 30 seconds on idle hosts).
func TestOnePassReadsTheStorageFiguresOnce(t *testing.T) {
	calls := 0
	st, err := api.StorageStats{PoolCapacity: 200, PoolAvailable: 50, BackupsKnown: true, BackupTotal: 1000, BackupFree: 100}, error(nil)
	src := alertSources{StorageFree: storageFree(func(context.Context) (api.StorageStats, error) { calls++; return st, err })}
	in := src.gather(context.Background())
	if calls != 1 {
		t.Errorf("one pass read the storage figures %d times, want 1", calls)
	}
	if in.PoolFreePercent == nil || *in.PoolFreePercent != 25 || in.BackupStoreFreePercent == nil || *in.BackupStoreFreePercent != 10 {
		t.Errorf("pool %v, backup %v; want 25 and 10", in.PoolFreePercent, in.BackupStoreFreePercent)
	}
	st.BackupsKnown = false
	if in = src.gather(context.Background()); in.PoolFreePercent == nil || in.BackupStoreFreePercent != nil {
		t.Error("an unknown backup store must not hide the pool, nor be reported")
	}
	err = errors.New("unavailable")
	if in = src.gather(context.Background()); in.PoolFreePercent != nil || in.BackupStoreFreePercent != nil {
		t.Error("a failed reading must report nothing")
	}
}
