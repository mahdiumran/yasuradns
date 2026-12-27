package audit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"yasuradns/internal/db"
)

func TestWriteAndListNewestFirst(t *testing.T) {
	d, err := db.OpenAndMigrate(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	if err := Write(ctx, d, Entry{ActorID: 1, IP: "1.1.1.1", Action: "config.apply", Summary: "one", Result: "ok", TS: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := Write(ctx, d, Entry{ActorID: 2, IP: "2.2.2.2", Action: "config.discard", Summary: "two", TS: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rows, err := List(ctx, d, 10)
	if err != nil || len(rows) != 2 || rows[0].Action != "config.discard" || rows[1].ActorID != 1 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}
