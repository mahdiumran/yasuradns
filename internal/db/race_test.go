package db

import (
	"context"
	"path/filepath"
	"testing"
)

func TestConcurrentFirstMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "yasuradns.db")
	errs := make(chan error)
	for range 4 {
		go func() {
			d, err := OpenAndMigrate(context.Background(), path)
			if err == nil {
				d.Close()
			}
			errs <- err
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
