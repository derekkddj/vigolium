package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/vigolium/vigolium/pkg/database"
)

// streamDBEnvelopes writes db export's jsonl: the selected records as
// http_record envelopes, read one page at a time from src, then the selected
// findings as finding envelopes. Findings are not discovered through the
// traffic page: each type uses its shared predicates and pagination, so
// receipt-only findings remain selectable, two record links cannot duplicate a
// finding, and every finding carries its exact selected evidence (hydrated one
// receipt set at a time). The count is the number of emitted envelopes.
func streamDBEnvelopes(ctx context.Context, db *database.DB, filters database.QueryFilters, src *dbExportSource, out io.Writer) (int, map[string]int, error) {
	scope := dbExportScope()
	counts := map[string]int{"records": 0, "http_record": 0, "finding": 0}
	n := 0
	if scope.includes("http") {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		err := src.each(ctx, func(rec *database.HTTPRecord) error {
			if err := enc.Encode(exportEnvelope{Type: "http_record", Data: rec}); err != nil {
				return fmt.Errorf("failed to write output: %w", err)
			}
			n++
			return nil
		})
		counts["http_record"], counts["records"] = n, n
		if err != nil {
			return n, counts, err
		}
	}
	if scope.includes("findings") {
		count, err := exportFindingJSONL(ctx, db, filters, out)
		n += count
		counts["finding"], counts["records"] = count, n
		if err != nil {
			return n, counts, err
		}
	}
	return n, counts, nil
}
