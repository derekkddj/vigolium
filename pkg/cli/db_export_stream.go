package cli

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/uptrace/bun"
	"github.com/vigolium/vigolium/pkg/database"
)

// dbRecordCSVColumns is the header row of `db export --format csv`.
var dbRecordCSVColumns = []string{"uuid", "hostname", "port", "method", "path", "status_code", "response_time_ms", "content_type", "source", "risk_score", "surface_score", "remarks", "created_at"}

// bundleDataReference points a report row at its authoritative line in the
// bundle's data file.
type bundleDataReference struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

// streamDBBundleRows holds one table row at a time; its cursor is closed before
// another table (or any finding receipt hydration) starts.
func streamDBBundleRows[T any](ctx context.Context, db *database.DB, q *bun.SelectQuery, kind string, emit func(string, any) error) error {
	rows, err := q.Rows(ctx)
	if err != nil {
		return fmt.Errorf("query %s: %w", kind, err)
	}
	defer rows.Close()
	for rows.Next() {
		row := new(T)
		if err := db.ScanRow(ctx, rows, row); err != nil {
			return err
		}
		if err := emit(kind, row); err != nil {
			return err
		}
	}
	return rows.Err()
}

func writeDBBundleFile(tw *tar.Writer, name, path string, now time.Time) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Size: info.Size(), Mode: 0o600, ModTime: now}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}
