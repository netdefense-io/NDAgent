//go:build integration
// +build integration

package tasks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/netdefense-io/ndagent/internal/opnapi"
)

// TestIntegration_SyncCron runs the CRON family against a lab device: create,
// a second pass that writes nothing, an update, a refusal by the device, a
// hand-made job left alone, and the sweep. Every job is disabled and scheduled
// for the 31st of February, so none ever runs. It needs a device that holds no
// managed cron job, since the sweep removes every one it does not want.
//
//	go test -tags=integration -run TestIntegration_SyncCron ./internal/tasks/
func TestIntegration_SyncCron(t *testing.T) {
	client := integrationClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	listed, err := client.ListCronJobs(ctx)
	if err != nil {
		t.Fatalf("ListCronJobs: %v", err)
	}
	for _, job := range listed {
		if opnapi.IsManagedByDescription(job.Values["description"]) {
			t.Skipf("the device holds managed cron job %s; this test would delete it", job.UUID)
		}
	}

	never := `"enabled":false,"minutes":"0","hours":"0","days":"31","months":"2"`
	poll := `{"description":"ndintegration poll",` + never + `,"command":"firmware poll","parameters":["-x"]}`
	archive := `{"description":"ndintegration archive",` + never + `,"command":"syslog archive"}`
	payload := func(contents ...string) map[string]interface{} {
		var snippets []cronSnippet
		for i, c := range contents {
			snippets = append(snippets, cronSnippet{name: "ndintegration-" + string(rune('a'+i)), templates: []string{"ndintegration"}, content: c})
		}
		return cronPayload(snippets...)
	}
	run := func(p map[string]interface{}) SyncAPIResult {
		t.Helper()
		res := syncCronFromPayload(ctx, client, p)
		assertErrorsHaveItems(t, res)
		return res
	}

	hand, err := client.AddCronJob(ctx, map[string]string{
		"origin": "cron", "enabled": "0", "minutes": "0", "hours": "0", "days": "31", "months": "2",
		"weekdays": "*", "who": "root", "command": "syslog archive", "parameters": "", "description": "ndintegration archive",
	})
	if err != nil {
		t.Fatalf("adding the hand-made job: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		if res := syncCronFromPayload(cleanupCtx, client, map[string]interface{}{}); !res.Success {
			t.Errorf("sweeping the test's jobs: %v", res.Errors)
		}
		if err := client.DeleteCronJob(cleanupCtx, hand); err != nil {
			t.Errorf("deleting the hand-made job %s: %v", hand, err)
		}
	})

	res := run(payload(poll, archive))
	if !res.Success || len(cronItems(res, "created")) != 2 {
		t.Fatalf("create: %+v", res)
	}
	created := cronItems(res, "created")
	job, err := client.GetCronJob(ctx, created[0].UUID)
	if err != nil {
		t.Fatal(err)
	}
	if job.Values["description"] != "ndintegration poll [nd-template:ndintegration]" || job.Values["enabled"] != "0" ||
		job.Values["command"] != "firmware poll" || job.Values["parameters"] != "-x" || job.Values["origin"] != "cron" {
		t.Errorf("created job reads back as %v", job.Values)
	}

	// The device stores what was sent: a second pass is all unchanged.
	if res := run(payload(poll, archive)); !res.Success || len(cronItems(res, "unchanged")) != 2 {
		t.Fatalf("second pass: %+v", res)
	}

	changed := strings.Replace(poll, `"hours":"0"`, `"hours":"1"`, 1)
	res = run(payload(changed, archive))
	if updated := cronItems(res, "updated"); !res.Success || len(updated) != 1 || updated[0].UUID != created[0].UUID {
		t.Fatalf("update: %+v", res)
	}

	missing := `{"description":"ndintegration missing",` + never + `,"command":"ndintegration nosuchaction"}`
	res = run(payload(changed, archive, missing))
	if res.Success || len(res.Errors) != 1 {
		t.Fatalf("refusal: %+v", res)
	}
	for _, item := range res.Results {
		if item.Status == "error" && item.Code != codeCronRejectedByDevice {
			t.Errorf("refused item %+v", item)
		}
	}

	res = run(map[string]interface{}{})
	if !res.Success || len(cronItems(res, "deleted")) != 2 {
		t.Fatalf("sweep: %+v", res)
	}
	kept, err := client.GetCronJob(ctx, hand)
	if err != nil || kept.Values["description"] != "ndintegration archive" {
		t.Errorf("the hand-made job did not survive the sweep: %v %v", kept.Values, err)
	}
}
