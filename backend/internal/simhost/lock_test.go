package simhost

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// The simulated helper is one process per request, so requests that overlap (a create and the boot policy's autostart pass) are separate Hosts over one
// directory that share no mutex. Every one of their changes must survive and none may fail: a lost update once made a started VM disappear from the browser tier.
func TestSeparateHostsOverOneDirectoryLoseNoUpdate(t *testing.T) {
	dir := t.TempDir()
	const writers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				h, err := New(dir) // a fresh Host per change, like a fresh helper process
				if err == nil {
					err = h.CreateRootVolume(context.Background(), "svavyom", fmt.Sprintf("vol-%d-%d", w, i), 1<<30, "")
				}
				if err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	failed := 0
	for err := range errs {
		failed++
		if failed == 1 {
			t.Errorf("a concurrent change failed: %v", err)
		}
	}
	h, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(h.Load().Volumes); got != writers*each {
		t.Errorf("%d of %d changes survived (%d failed)", got, writers*each, failed)
	}
}
