package panel

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/Sir-MmD/dns-ui/internal/cdn"
)

func (w *webServer) cdnHealth(rw http.ResponseWriter, r *http.Request) {
	if w.p.CDN == nil {
		writeJSON(rw, map[string]any{"profiles": map[string]any{}, "health": []any{}, "decisions": []any{}})
		return
	}
	writeJSON(rw, w.p.CDN.HealthReport())
}

// cdnProbeReport ingests one or a batch of client-network Direct CDN probe samples.
// Foreign/Germany proxy egress vantage samples are rejected with 400.
func (w *webServer) cdnProbeReport(rw http.ResponseWriter, r *http.Request) {
	if w.p.CDN == nil {
		writeErr(rw, 503, "Direct CDN selector is not initialized")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	var batch struct {
		Samples []cdn.ProbeSample `json:"samples"`
	}
	if err := json.Unmarshal(body, &batch); err == nil && len(batch.Samples) > 0 {
		if len(batch.Samples) > 200 {
			writeErr(rw, 400, "at most 200 samples per request")
			return
		}
		var accepted []cdn.HealthEntry
		var errs []string
		for _, s := range batch.Samples {
			e, err := w.p.CDN.IngestProbe(s)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			accepted = append(accepted, e)
		}
		if len(accepted) == 0 && len(errs) > 0 {
			writeErr(rw, 400, errs[0])
			return
		}
		writeJSON(rw, map[string]any{"ok": true, "accepted": len(accepted), "rejected": len(errs), "errors": errs, "entries": accepted})
		return
	}
	var single cdn.ProbeSample
	if err := json.Unmarshal(body, &single); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	e, err := w.p.CDN.IngestProbe(single)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"ok": true, "accepted": 1, "entry": e})
}
