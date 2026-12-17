package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/agent"
	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/database"
)

const pinOtherProject = "33333333-3333-4333-8333-333333333333"

// seedPinnedRuns stores the earlier runs a pinned scan_uuid may collide with.
func seedPinnedRuns(t *testing.T, repo *database.Repository) {
	t.Helper()
	for _, run := range []*database.AgenticScan{
		{UUID: "10000001-0000-4000-8000-000000000001", ProjectUUID: database.DefaultProjectUUID, Mode: "swarm", Status: "running"},
		{UUID: "10000002-0000-4000-8000-000000000002", ProjectUUID: database.DefaultProjectUUID, Mode: "swarm", Status: "completed"},
		{UUID: "10000003-0000-4000-8000-000000000003", ProjectUUID: pinOtherProject, Mode: "swarm", Status: "completed"},
		{UUID: "10000004-0000-4000-8000-000000000004", ProjectUUID: database.DefaultProjectUUID, Mode: "audit", Status: "failed"},
		{UUID: "10000005-0000-4000-8000-000000000005", ProjectUUID: database.DefaultProjectUUID, Mode: "audit", Status: "running"},
		{UUID: "10000006-0000-4000-8000-000000000006", ProjectUUID: database.DefaultProjectUUID, Mode: "query", Status: "completed"},
		{UUID: "10000007-0000-4000-8000-000000000007", ProjectUUID: database.DefaultProjectUUID, Mode: "autopilot", Status: "completed"},
	} {
		if err := repo.CreateAgenticScan(context.Background(), run); err != nil {
			t.Fatalf("seed %s: %v", run.UUID, err)
		}
	}
}

func assertPinRefused(t *testing.T, status int, body []byte, contains string) {
	t.Helper()
	if status != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body %s", status, body)
	}
	// v1 error body: {"error": msg, "code": status, "error_code": code}.
	var env struct {
		Error     string                `json:"error"`
		ErrorCode apicontract.ErrorCode `json:"error_code"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if env.ErrorCode != apicontract.CodeConflict {
		t.Errorf("error_code = %q, want %q; body %s", env.ErrorCode, apicontract.CodeConflict, body)
	}
	if !strings.Contains(env.Error, contains) {
		t.Errorf("error %q should contain %q", env.Error, contains)
	}
	if strings.Contains(string(body), pinOtherProject) {
		t.Errorf("refusal disclosed the other project's UUID: %s", body)
	}
}

// Regression: the REST agent endpoints only refused a scan_uuid of another
// project. Like `agent audit|swarm|query --scan-uuid`, they must also refuse a
// run of another mode and a finished run, before any row or slot is taken.
func TestAgentEndpoints_RefusePinnedScanUUID(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)
	app := newAgentTestApp(h)

	cases := []struct {
		name, path string
		body       map[string]any
		contains   string
		pinned     string
	}{
		{"swarm: finished swarm", "/api/agent/run/swarm", map[string]any{"input": "https://example.com"}, "already finished (completed)", "10000002-0000-4000-8000-000000000002"},
		{"swarm: another project, even resuming", "/api/agent/run/swarm", map[string]any{"input": "https://example.com", "start_from": "scan"}, "another project", "10000003-0000-4000-8000-000000000003"},
		{"swarm: another mode, even resuming", "/api/agent/run/swarm", map[string]any{"input": "https://example.com", "start_from": "scan"}, `existing "audit" run`, "10000004-0000-4000-8000-000000000004"},
		{"query: finished query", "/api/agent/run/query", map[string]any{"prompt": "hi"}, "already finished", "10000006-0000-4000-8000-000000000006"},
		{"query: another mode", "/api/agent/run/query", map[string]any{"prompt": "hi"}, `existing "swarm" run`, "10000001-0000-4000-8000-000000000001"},
		{"autopilot: finished autopilot", "/api/agent/run/autopilot", map[string]any{"target": "https://example.com"}, "already finished", "10000007-0000-4000-8000-000000000007"},
		{"autopilot: another project", "/api/agent/run/autopilot", map[string]any{"target": "https://example.com"}, "another project", "10000003-0000-4000-8000-000000000003"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.body["scan_uuid"] = tc.pinned
			resp, body, err := postJSON(app, tc.path, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			assertPinRefused(t, resp.StatusCode, body, tc.contains)
			if !strings.Contains(string(body), "scan_uuid "+tc.pinned) {
				t.Errorf("message should name the REST field: %s", body)
			}
		})
	}

	// Nothing was registered or touched for any refused request.
	h.agentMu.Lock()
	n := len(h.agenticScanStatus)
	h.agentMu.Unlock()
	if n != 0 {
		t.Errorf("refused requests registered %d runs", n)
	}
	if got := len(h.agentHeavySem); got != 0 {
		t.Errorf("refused requests left %d heavy slots taken", got)
	}
	for _, id := range []string{"10000002-0000-4000-8000-000000000002", "10000006-0000-4000-8000-000000000006", "10000007-0000-4000-8000-000000000007"} {
		run, err := repo.GetAgenticScan(context.Background(), id)
		if err != nil || run.Status != "completed" {
			t.Errorf("%s was rewritten: %+v (err %v)", id, run, err)
		}
	}
}

// The audit entry points (single-driver and driver=auto/both) apply the same
// rule; audit never resumes.
func TestAuditStart_RefusesPinnedScanUUID(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)

	cleaned := 0
	app := fiber.New()
	app.Post("/single/:pin", func(c fiber.Ctx) error {
		return h.startAuditRun(c, auditRunPlan{
			source:      "/nonexistent",
			scanUUID:    c.Params("pin"),
			timeout:     time.Minute,
			harness:     agent.DefaultAuditHarness(),
			authCleanup: func() { cleaned++ },
		})
	})
	app.Post("/combined/:pin", func(c fiber.Ctx) error {
		return h.startCombinedAuditRun(c, agent.AuditDriverAuto, AgentAuditRequest{Source: "/nonexistent", ScanUUID: c.Params("pin")},
			[]string{"lite"}, nil, agent.AuditDriverIntensityPreset{Timeout: time.Minute}, nil,
			agent.AuthOverride{}, agent.AuthOverride{}, func() { cleaned++ })
	})

	for _, tc := range []struct{ path, contains string }{
		{"/single/10000004-0000-4000-8000-000000000004", "already finished (failed)"},
		{"/single/10000001-0000-4000-8000-000000000001", `existing "swarm" run, not a new audit run`},
		{"/single/10000003-0000-4000-8000-000000000003", "another project"},
		{"/combined/10000004-0000-4000-8000-000000000004", "already finished (failed)"},
		{"/combined/10000001-0000-4000-8000-000000000001", `existing "swarm" run, not a new audit run`},
		{"/combined/10000003-0000-4000-8000-000000000003", "another project"},
	} {
		status, body := doReq(t, app, http.MethodPost, tc.path, "", nil)
		assertPinRefused(t, status, body, tc.contains)
	}
	if cleaned != 6 {
		t.Errorf("auth cleanup ran %d times, want once per refused request (6)", cleaned)
	}
	if got := len(h.agentHeavySem); got != 0 {
		t.Errorf("refused requests left %d heavy slots taken", got)
	}
}

// What the rule allows: a fresh UUID, a row another node pre-created for this
// very run (same project and mode, still running), and a finished swarm when
// start_from re-enters it.
func TestRefusePinnedAgentRun_Allows(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)

	app := fiber.New()
	app.Post("/check", func(c fiber.Ctx) error {
		refused, err := h.refusePinnedAgentRun(c, c.Query("pin"), c.Query("project"), c.Query("mode"), c.Query("resume") == "1")
		if refused {
			return err
		}
		return c.SendStatus(http.StatusNoContent)
	})
	for _, q := range []string{
		"pin=&mode=swarm",
		"pin=fresh-uuid&mode=swarm",
		"pin=10000001-0000-4000-8000-000000000001&mode=swarm",
		"pin=10000005-0000-4000-8000-000000000005&mode=audit",
		"pin=10000002-0000-4000-8000-000000000002&mode=swarm&resume=1",
		"pin=10000003-0000-4000-8000-000000000003&mode=swarm&project=" + pinOtherProject + "&resume=1",
	} {
		if status, body := doReq(t, app, http.MethodPost, "/check?"+q, "", nil); status != http.StatusNoContent {
			t.Errorf("%s: status %d, want 204; body %s", q, status, body)
		}
	}
	// Resuming never lifts the other-mode refusal.
	status, body := doReq(t, app, http.MethodPost, "/check?pin=10000004-0000-4000-8000-000000000004&mode=swarm&resume=1", "", nil)
	assertPinRefused(t, status, body, `existing "audit" run`)
}
