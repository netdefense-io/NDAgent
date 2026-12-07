package tasks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/netdefense-io/ndagent/internal/opnapi"
)

// fakeCron mirrors OPNsense's cron API as measured on 26.7.8: addJob mints a
// random uuid and fills omitted fields from the defaults (enabled on), setJob
// never creates a job, delJob refuses a job another service registered while
// its command exists, getJob answers the command as an option list, and a
// command that is not on the device's list is refused with a validation.
type fakeCron struct {
	mu           sync.Mutex
	jobs         map[string]map[string]string
	order        []string
	commands     map[string]bool
	minted       int
	adds, sets   int
	dels         int
	reconfigures int
	listStatus   int
	getStatus    int
	calls        []string
}

func newFakeCron(t *testing.T) (*fakeCron, *opnapi.Client) {
	t.Helper()
	f := &fakeCron{jobs: map[string]map[string]string{}, commands: map[string]bool{
		"syslog archive": true, "filter update bogons": true, "firmware poll": true, "system reboot": true,
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.serve)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return f, opnapi.NewClient(server.URL, "key", "secret", true)
}

var cronDefaults = map[string]string{
	"origin": "cron", "enabled": "1", "minutes": "0", "hours": "0", "days": "*",
	"months": "*", "weekdays": "*", "who": "root", "command": "", "parameters": "", "description": "",
}

// seed puts a job on the device as a hand or a plugin would, and returns its uuid.
func (f *fakeCron) seed(values map[string]string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	uuid := f.mint()
	job := map[string]string{}
	for k, v := range cronDefaults {
		job[k] = v
	}
	for k, v := range values {
		job[k] = v
	}
	f.jobs[uuid] = job
	f.order = append(f.order, uuid)
	return uuid
}

func (f *fakeCron) mint() string {
	f.minted++
	return fmt.Sprintf("5e1d%04x-0000-4000-8000-000000000000", f.minted)
}

func (f *fakeCron) writes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.adds + f.sets + f.dels
}

func (f *fakeCron) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/cron/")
	f.calls = append(f.calls, r.Method+" "+path)
	answer := func(v interface{}) { _ = json.NewEncoder(w).Encode(v) }
	body := func() map[string]string {
		var req struct {
			Job map[string]string `json:"job"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		return req.Job
	}
	validate := func(job map[string]string) map[string]string {
		if !f.commands[job["command"]] {
			return map[string]string{"job.command": "Select a command from the list."}
		}
		return nil
	}
	switch {
	case path == "settings/searchJobs":
		if f.listStatus != 0 {
			w.WriteHeader(f.listStatus)
			return
		}
		rows := []map[string]string{}
		for _, uuid := range f.order {
			job := f.jobs[uuid]
			rows = append(rows, map[string]string{"uuid": uuid, "description": job["description"], "command": "label of " + job["command"], "enabled": job["enabled"]})
		}
		answer(map[string]interface{}{"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
	case strings.HasPrefix(path, "settings/getJob/"):
		if f.getStatus != 0 {
			w.WriteHeader(f.getStatus)
			return
		}
		job, ok := f.jobs[strings.TrimPrefix(path, "settings/getJob/")]
		if !ok {
			answer([]string{})
			return
		}
		out := map[string]interface{}{}
		for k, v := range job {
			out[k] = v
		}
		options := map[string]interface{}{}
		for c := range f.commands {
			sel := 0
			if c == job["command"] {
				sel = 1
			}
			options[c] = map[string]interface{}{"value": "label of " + c, "selected": sel}
		}
		out["command"] = options
		answer(map[string]interface{}{"job": out})
	case path == "settings/addJob":
		in := body()
		job := map[string]string{}
		for k, v := range cronDefaults {
			job[k] = v
		}
		for k, v := range in {
			job[k] = v
		}
		if v := validate(job); v != nil {
			answer(map[string]interface{}{"result": "failed", "validations": v})
			return
		}
		f.adds++
		uuid := f.mint()
		f.jobs[uuid] = job
		f.order = append(f.order, uuid)
		answer(map[string]string{"result": "saved", "uuid": uuid})
	case strings.HasPrefix(path, "settings/setJob/"):
		job, ok := f.jobs[strings.TrimPrefix(path, "settings/setJob/")]
		if !ok {
			answer(map[string]string{"result": "failed"})
			return
		}
		in := body()
		next := map[string]string{}
		for k, v := range job {
			next[k] = v
		}
		for k, v := range in {
			next[k] = v
		}
		if v := validate(next); v != nil {
			answer(map[string]interface{}{"result": "failed", "validations": v})
			return
		}
		f.sets++
		for k, v := range next {
			job[k] = v
		}
		answer(map[string]string{"result": "saved"})
	case strings.HasPrefix(path, "settings/delJob/"):
		uuid := strings.TrimPrefix(path, "settings/delJob/")
		job, ok := f.jobs[uuid]
		if !ok {
			answer(map[string]string{"result": "failed"})
			return
		}
		if job["origin"] != "cron" {
			w.WriteHeader(http.StatusInternalServerError)
			answer(map[string]string{"errorMessage": "Cannot delete this automatically registered cron job."})
			return
		}
		f.dels++
		delete(f.jobs, uuid)
		for i, u := range f.order {
			if u == uuid {
				f.order = append(f.order[:i], f.order[i+1:]...)
				break
			}
		}
		answer(map[string]string{"result": "deleted"})
	case path == "service/reconfigure":
		f.reconfigures++
		answer(map[string]string{"status": "ok"})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// useCronRelease sets the release the floor reads, for the rest of the test.
func useCronRelease(t *testing.T, version, product string) {
	t.Helper()
	prev := cronInstalledRelease
	cronInstalledRelease = func(context.Context, *opnapi.Client) (opnapi.ProductRelease, error) {
		var r opnapi.ProductRelease
		r.Raw, r.Product = version, product
		_, err := fmt.Sscanf(version, "%d.%d.%d", &r.Major, &r.Minor, &r.Patch)
		return r, err
	}
	t.Cleanup(func() { cronInstalledRelease = prev })
}

type cronSnippet struct {
	name      string
	templates []string
	content   string
}

func cronPayload(snippets ...cronSnippet) map[string]interface{} {
	var list []interface{}
	for _, s := range snippets {
		var templates []interface{}
		for _, t := range s.templates {
			templates = append(templates, t)
		}
		list = append(list, map[string]interface{}{
			"config_type": "CRON", "snippet_name": s.name, "template_name": templates, "content": s.content,
		})
	}
	return map[string]interface{}{"snippets": list}
}

const (
	cronArchive = `{"description":"Archive logs","enabled":true,"command":"syslog archive","minutes":"*/5","hours":"*"}`
	cronBogons  = `{"description":"Bogons","command":"filter update bogons","parameters":["a b","$(id)"],"minutes":"30","hours":"3"}`
)

// runCron runs the family as HandleSyncAPI does, with a fresh apply record.
func runCron(t *testing.T, client *opnapi.Client, payload map[string]interface{}) SyncAPIResult {
	t.Helper()
	res := syncCronFromPayload(syncCtx(), client, payload)
	assertErrorsHaveItems(t, res)
	return res
}

// assertErrorsHaveItems holds the rule that every errors entry has a
// non-success result item carrying it.
func assertErrorsHaveItems(t *testing.T, res SyncAPIResult) {
	t.Helper()
	for _, msg := range res.Errors {
		found := false
		for _, item := range res.Results {
			if item.Error == msg && item.Status != "success" {
				found = true
			}
		}
		if !found {
			t.Errorf("error %q has no matching non-success item in %+v", msg, res.Results)
		}
	}
	if res.Success != (len(res.Errors) == 0) {
		t.Errorf("success %v with %d errors", res.Success, len(res.Errors))
	}
}

func cronItems(res SyncAPIResult, action string) []SyncAPIItemResult {
	var out []SyncAPIItemResult
	for _, item := range res.Results {
		if item.Type == cronItemType && item.Action == action {
			out = append(out, item)
		}
	}
	return out
}

func TestSyncCron_CreatesTaggedJobsWithFullBodies(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)

	res := runCron(t, client, cronPayload(
		cronSnippet{"archive", []string{"base"}, cronArchive},
		cronSnippet{"bogons", []string{"base", "edge"}, cronBogons},
	))
	if !res.Success || len(cronItems(res, "created")) != 2 {
		t.Fatalf("result %+v", res)
	}
	if f.reconfigures != 1 {
		t.Errorf("%d reconfigures, want 1", f.reconfigures)
	}
	archive, bogons := f.jobs[f.order[0]], f.jobs[f.order[1]]
	if archive["description"] != "Archive logs [nd-template:base]" || archive["enabled"] != "1" || archive["minutes"] != "*/5" || archive["days"] != "*" {
		t.Errorf("archive job %v", archive)
	}
	// A left-out enabled is off, never the model's default on.
	if bogons["enabled"] != "0" {
		t.Errorf("bogons enabled = %q, want 0", bogons["enabled"])
	}
	if bogons["parameters"] != "a b\n$(id)" || bogons["description"] != "Bogons [nd-template:base] [nd-template:edge]" {
		t.Errorf("bogons job %v", bogons)
	}
	if res.Results[0].UUID != f.order[0] {
		t.Errorf("item uuid %q, want the minted %q", res.Results[0].UUID, f.order[0])
	}
}

func TestSyncCron_SecondPassWritesNothing(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	payload := cronPayload(cronSnippet{"archive", []string{"base"}, cronArchive}, cronSnippet{"bogons", []string{"base"}, cronBogons})
	runCron(t, client, payload)
	writes, reconfigures := f.writes(), f.reconfigures

	res := runCron(t, client, payload)
	if !res.Success || len(cronItems(res, "unchanged")) != 2 {
		t.Fatalf("result %+v", res)
	}
	if f.writes() != writes || f.reconfigures != reconfigures {
		t.Errorf("second pass wrote %d and reconfigured %d times", f.writes()-writes, f.reconfigures-reconfigures)
	}
}

func TestSyncCron_ChangeUpdatesTheSameJob(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	runCron(t, client, cronPayload(cronSnippet{"archive", []string{"base"}, cronArchive}))
	uuid := f.order[0]

	changed := strings.Replace(cronArchive, `"*/5"`, `"*/10"`, 1)
	res := runCron(t, client, cronPayload(cronSnippet{"archive", []string{"base"}, changed}))
	if updated := cronItems(res, "updated"); len(updated) != 1 || updated[0].UUID != uuid {
		t.Fatalf("result %+v", res)
	}
	if f.sets != 1 || f.adds != 1 || f.dels != 0 || f.reconfigures != 2 {
		t.Errorf("adds %d sets %d dels %d reconfigures %d", f.adds, f.sets, f.dels, f.reconfigures)
	}
	if f.jobs[uuid]["minutes"] != "*/10" {
		t.Errorf("job %v", f.jobs[uuid])
	}

	// A template rename changes the tag only: still the same job, updated.
	res = runCron(t, client, cronPayload(cronSnippet{"archive", []string{"renamed"}, changed}))
	if updated := cronItems(res, "updated"); len(updated) != 1 || updated[0].UUID != uuid {
		t.Fatalf("after rename %+v", res)
	}
	if f.jobs[uuid]["description"] != "Archive logs [nd-template:renamed]" {
		t.Errorf("description %q", f.jobs[uuid]["description"])
	}
}

// A description the device stores trimmed still pairs by description.
func TestSyncCron_UntrimmedDescriptionUpdatesInPlace(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	padded := `{"description":" Padded ","command":"syslog archive","minutes":"1"}`
	runCron(t, client, cronPayload(cronSnippet{"p", []string{"t"}, padded}))
	uuid := f.order[0]
	res := runCron(t, client, cronPayload(cronSnippet{"p", []string{"t"}, strings.Replace(padded, `"1"`, `"2"`, 1)}))
	if updated := cronItems(res, "updated"); len(updated) != 1 || updated[0].UUID != uuid || f.dels != 0 {
		t.Fatalf("result %+v dels %d", res, f.dels)
	}
}

func TestSyncCron_HandEditIsReasserted(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	payload := cronPayload(cronSnippet{"archive", []string{"base"}, cronArchive})
	runCron(t, client, payload)
	uuid := f.order[0]
	f.jobs[uuid]["enabled"] = "0"

	res := runCron(t, client, payload)
	if len(cronItems(res, "updated")) != 1 || f.jobs[uuid]["enabled"] != "1" {
		t.Fatalf("result %+v job %v", res, f.jobs[uuid])
	}
}

func TestSyncCron_UntaggedAndPluginJobsAreNeverTouched(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	hand := f.seed(map[string]string{"description": "Archive logs", "command": "syslog archive"})
	plugin := f.seed(map[string]string{"description": "IDS", "origin": "IDS", "command": "firmware poll"})
	snapshot := func() string {
		b, _ := json.Marshal(map[string]interface{}{"h": f.jobs[hand], "p": f.jobs[plugin]})
		return string(b)
	}
	before := snapshot()

	// A desired job with the hand-made job's description is created beside it.
	res := runCron(t, client, cronPayload(cronSnippet{"archive", []string{"base"}, cronArchive}))
	if len(cronItems(res, "created")) != 1 {
		t.Fatalf("result %+v", res)
	}
	// Nothing desired: the sweep deletes only the managed job.
	res = runCron(t, client, cronPayload())
	if deleted := cronItems(res, "deleted"); len(deleted) != 1 || deleted[0].UUID == hand || deleted[0].UUID == plugin {
		t.Fatalf("sweep %+v", res)
	}
	if snapshot() != before || len(f.jobs) != 2 {
		t.Errorf("unmanaged jobs changed: %s -> %s (%d jobs)", before, snapshot(), len(f.jobs))
	}
}

func TestSyncCron_SweepDeletesAndReconfiguresOnce(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	runCron(t, client, cronPayload(cronSnippet{"a", []string{"base"}, cronArchive}, cronSnippet{"b", []string{"base"}, cronBogons}))
	reconfigures := f.reconfigures

	res := runCron(t, client, map[string]interface{}{})
	if !res.Success || len(cronItems(res, "deleted")) != 2 || len(f.jobs) != 0 {
		t.Fatalf("result %+v", res)
	}
	if f.reconfigures != reconfigures+1 {
		t.Errorf("%d reconfigures for the sweep, want 1", f.reconfigures-reconfigures)
	}
}

func TestSyncCron_NothingManagedNothingWantedCallsNoWrite(t *testing.T) {
	useNoApplyRecord(t) // a missing record owes every service as a guess
	f, client := newFakeCron(t)
	f.seed(map[string]string{"description": "hand", "command": "firmware poll"})

	res := runCron(t, client, map[string]interface{}{})
	if !res.Success || len(res.Results) != 0 || f.writes() != 0 || f.reconfigures != 0 {
		t.Fatalf("result %+v writes %d reconfigures %d", res, f.writes(), f.reconfigures)
	}
}

func TestSyncCron_DuplicateDescriptionsPairOneToOne(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	one := `{"description":"Same","command":"syslog archive","minutes":"1"}`
	two := `{"description":"Same","command":"syslog archive","minutes":"2"}`
	payload := cronPayload(cronSnippet{"one", []string{"t"}, one}, cronSnippet{"two", []string{"t"}, two})
	runCron(t, client, payload)
	if len(f.jobs) != 2 {
		t.Fatalf("%d jobs", len(f.jobs))
	}
	writes := f.writes()
	// Listed in the other order, each still finds its identical job.
	res := runCron(t, client, cronPayload(cronSnippet{"two", []string{"t"}, two}, cronSnippet{"one", []string{"t"}, one}))
	if len(cronItems(res, "unchanged")) != 2 || f.writes() != writes {
		t.Fatalf("result %+v", res)
	}
}

func TestSyncCron_DeviceRefusalFailsThatJobOnly(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	missing := `{"description":"Gone","command":"ipsec reconfigure"}`

	res := runCron(t, client, cronPayload(cronSnippet{"gone", []string{"t"}, missing}, cronSnippet{"a", []string{"t"}, cronArchive}))
	if res.Success || len(res.Errors) != 1 {
		t.Fatalf("result %+v", res)
	}
	var refused SyncAPIItemResult
	for _, item := range res.Results {
		if item.Status == "error" {
			refused = item
		}
	}
	if refused.Code != codeCronRejectedByDevice || !strings.Contains(refused.Error, "Select a command from the list.") || !strings.Contains(refused.Error, `snippet "gone"`) {
		t.Errorf("refused item %+v", refused)
	}
	if len(f.jobs) != 1 || f.reconfigures != 1 {
		t.Errorf("jobs %d reconfigures %d", len(f.jobs), f.reconfigures)
	}
}

func TestSyncCron_RefusedUpdateKeepsTheLiveJob(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}))
	uuid := f.order[0]

	// The command was renamed by a firmware upgrade: the update is refused
	// and the job the device runs stays.
	renamed := strings.Replace(cronArchive, "syslog archive", "syslog rotate", 1)
	res := runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, renamed}))
	if res.Success || f.dels != 0 || f.jobs[uuid] == nil {
		t.Fatalf("result %+v dels %d", res, f.dels)
	}
}

func TestSyncCron_ReleaseFloor(t *testing.T) {
	cases := []struct {
		version, product string
		allowed          bool
	}{
		{"26.1.7", "opnsense", false},
		{"26.1.8", "opnsense", true},
		{"26.7.8", "opnsense-devel", true},
		{"26.4.0", "opnsense-business", false},
		{"26.4.1", "opnsense-business", true},
		{"26.1.9", "", false}, // unknown edition: must meet both floors
		{"26.4.1", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.version+"/"+tc.product, func(t *testing.T) {
			useApplyRecord(t)
			useCronRelease(t, tc.version, tc.product)
			f, client := newFakeCron(t)
			res := runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}))
			if tc.allowed != res.Success || tc.allowed != (f.adds == 1) {
				t.Fatalf("result %+v adds %d", res, f.adds)
			}
			if !tc.allowed {
				if res.Results[0].Code != codeCronVersionUnsupported || !strings.Contains(res.Results[0].Error, tc.version) {
					t.Errorf("item %+v", res.Results[0])
				}
				if f.reconfigures != 0 {
					t.Errorf("a refused-only pass reconfigured")
				}
			}
		})
	}
}

func TestSyncCron_BelowTheFloorDeletesStillRunAndPairedJobsStay(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}, cronSnippet{"b", []string{"t"}, cronBogons}))
	kept := f.order[0]

	useCronRelease(t, "26.1.6", "opnsense")
	changed := strings.Replace(cronArchive, `"*/5"`, `"*/10"`, 1)
	res := runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, changed}))
	if res.Success || f.dels != 1 || f.jobs[kept] == nil || f.jobs[kept]["minutes"] != "*/5" {
		t.Fatalf("result %+v jobs %v", res, f.jobs)
	}
	if f.reconfigures != 2 {
		t.Errorf("the delete was not applied: %d reconfigures", f.reconfigures)
	}
}

func TestSyncCron_UnreadableContentWritesAndDeletesNothing(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}))
	calls := len(f.calls)

	for name, content := range map[string]string{
		"unknown key":     `{"description":"x","command":"syslog archive","uuid":"221f3268-0000-4000-8000-000000000000"}`,
		"no command":      `{"description":"x"}`,
		"no description":  `{"command":"syslog archive"}`,
		"string boolean":  `{"description":"x","command":"syslog archive","enabled":"1"}`,
		"string params":   `{"description":"x","command":"syslog archive","parameters":"a"}`,
		"trailing object": `{"description":"x","command":"syslog archive"}{}`,
	} {
		res := runCron(t, client, cronPayload(cronSnippet{"bad", []string{"t"}, content}))
		if res.Success || len(res.Results) != 1 || res.Results[0].Code != codeCronContentUnsupported {
			t.Errorf("%s: result %+v", name, res)
		}
	}
	res := runCron(t, client, cronPayload(cronSnippet{"untemplated", nil, cronArchive}))
	if res.Success {
		t.Errorf("a snippet without a template name was accepted: %+v", res)
	}
	if len(f.calls) != calls || len(f.jobs) != 1 {
		t.Errorf("unreadable content reached the device: %v", f.calls[calls:])
	}
}

func TestSyncCron_UnreadableDeviceWritesNothing(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	f.seed(map[string]string{"description": "old [nd-template:t]", "command": "firmware poll"})

	f.getStatus = http.StatusInternalServerError
	res := runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}))
	if res.Success || res.Results[0].Code != codeCronAPIUnavailable || f.writes() != 0 || f.reconfigures != 0 {
		t.Fatalf("result %+v", res)
	}

	f.getStatus, f.listStatus = 0, http.StatusNotFound
	res = runCron(t, client, cronPayload(cronSnippet{"a", []string{"t"}, cronArchive}))
	if res.Success || res.Results[0].Code != codeCronAPIUnavailable || f.writes() != 0 {
		t.Fatalf("404 with desired jobs: %+v", res)
	}
	res = runCron(t, client, map[string]interface{}{})
	if !res.Success || len(res.Results) != 0 {
		t.Fatalf("404 with nothing desired: %+v", res)
	}
}

func TestSyncCron_OwedApplyIsCaughtUp(t *testing.T) {
	useApplyRecord(t, applyCron)
	f, client := newFakeCron(t)
	f.seed(map[string]string{"description": "x [nd-template:t]", "command": "firmware poll", "enabled": "0"})
	useCronRelease(t, "26.7.8", "opnsense")
	runCron(t, client, cronPayload(cronSnippet{"x", []string{"t"}, `{"description":"x","command":"firmware poll"}`}))
	if f.writes() != 0 || f.reconfigures != 1 {
		t.Fatalf("writes %d reconfigures %d", f.writes(), f.reconfigures)
	}
	if recordOwes(t)[applyCron] {
		t.Error("the record still owes cron after the apply")
	}
}

func TestPullCron(t *testing.T) {
	f, client := newFakeCron(t)
	f.seed(map[string]string{"description": "Bogons [nd-template:t]", "command": "filter update bogons", "parameters": "a b\n$(id)", "enabled": "0", "minutes": "30"})
	f.seed(map[string]string{"description": "Hand", "command": "firmware poll"})
	f.seed(map[string]string{"description": "Twice", "command": "firmware poll"})
	f.seed(map[string]string{"description": "Twice", "command": "syslog archive"})

	got, _, err := pullConfig(context.Background(), client, "cron", "Bogons")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"command":"filter update bogons","days":"*","description":"Bogons","enabled":false,"hours":"0","minutes":"30","months":"*","parameters":["a b","$(id)"],"weekdays":"*"}`
	if b, _ := json.Marshal(got); string(b) != want {
		t.Errorf("pulled %s\nwant   %s", b, want)
	}
	// The pulled content is a CRON snippet the executor reads back.
	b, _ := json.Marshal(got)
	if _, err := parseAPICron(cronPayload(cronSnippet{"p", []string{"t"}, string(b)})); err != nil {
		t.Errorf("pulled content does not parse: %v", err)
	}

	hand, _, err := pullConfig(context.Background(), client, "cron", "Hand")
	if err != nil || hand["parameters"] == nil || len(hand["parameters"].([]string)) != 0 {
		t.Errorf("hand-made job: %v %v", hand, err)
	}
	if got, _, err := pullConfig(context.Background(), client, "cron", "Absent"); err != nil || got != nil {
		t.Errorf("absent job: %v %v", got, err)
	}
	if _, _, err := pullConfig(context.Background(), client, "cron", "Twice"); err == nil {
		t.Error("an ambiguous description was pulled")
	}
}

// pinnedCronScheduleSHA256 is the digest of NDDataModels'
// tests/fixtures/opnsense-cron/schedule.json; the copy in testdata stays
// byte-identical to it.
const pinnedCronScheduleSHA256 = "31c73f015d0dee9531a1b5f87cc724b37627880df581486413176ebf7a712982"

// The agent checks no schedule itself: every value of the shared grammar
// table, valid or not, reaches the device as written, and the device decides.
func TestSyncCron_ScheduleValuesReachTheDeviceAsWritten(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "opnsense-cron", "schedule.json"))
	if err != nil {
		t.Fatalf("shared test data is missing: %v", err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != pinnedCronScheduleSHA256 {
		t.Fatalf("schedule.json sha256 = %x, want %s: re-copy it from NDDataModels, never edit it", sum, pinnedCronScheduleSHA256)
	}
	var doc struct {
		Vectors []struct {
			Field string `json:"field"`
			Value string `json:"value"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Vectors) == 0 {
		t.Fatalf("decode schedule.json: %v (%d vectors)", err, len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		content, _ := json.Marshal(map[string]string{"description": "x", "command": "syslog archive", v.Field: v.Value})
		jobs, err := parseAPICron(cronPayload(cronSnippet{"s", []string{"t"}, string(content)}))
		if err != nil || len(jobs) != 1 || jobs[0].Body[v.Field] != v.Value {
			t.Errorf("%s %q: body %v, err %v", v.Field, v.Value, jobs, err)
		}
	}
}

// Decommission leaves cron jobs on the device (operator ruling, 2026-12-06).
func TestDecommissionLeavesCronJobs(t *testing.T) {
	src, err := os.ReadFile("decommission.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{"syncCronFromPayload", "executeSyncCron", "DeleteCronJob", "SetCronJob", "AddCronJob", "ReconfigureCron"} {
		if strings.Contains(string(src), call) {
			t.Errorf("decommission.go calls %s; decommission must leave cron jobs", call)
		}
	}
}

func TestSyncCron_TaggedPluginJobIsLeftAlone(t *testing.T) {
	useApplyRecord(t)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	plugin := f.seed(map[string]string{"description": "IDS [nd-template:t]", "origin": "IDS", "command": "firmware poll"})

	res := runCron(t, client, cronPayload(cronSnippet{"ids", []string{"t"}, `{"description":"IDS","command":"syslog archive"}`}))
	if !res.Success || f.jobs[plugin]["origin"] != "IDS" || f.jobs[plugin]["command"] != "firmware poll" || f.dels != 0 {
		t.Fatalf("result %+v plugin job %v", res, f.jobs[plugin])
	}
	if res = runCron(t, client, cronPayload()); !res.Success || f.jobs[plugin] == nil {
		t.Fatalf("sweep %+v", res)
	}
}

func TestSyncCron_ParametersThatCannotReadBackAreRefused(t *testing.T) {
	for name, params := range map[string]string{
		"empty":      `[""]`,
		"blank":      `["  "]`,
		"line break": `["a\nb"]`,
		"return":     `["a\rb"]`,
	} {
		content := `{"description":"x","command":"firmware poll","parameters":` + params + `}`
		if _, err := parseAPICron(cronPayload(cronSnippet{"p", []string{"t"}, content})); err == nil {
			t.Errorf("%s: accepted %s", name, params)
		}
	}
	if _, err := parseAPICron(cronPayload(cronSnippet{"p", []string{"t"}, `{"description":"[nd-template:x]","command":"firmware poll"}`})); err == nil {
		t.Error("a description that is only a tag was accepted")
	}
}

// A job that cannot be read partway through the list stops the family before
// any write, and leaves an owed apply owed.
func TestSyncCron_ReadFailurePartwayKeepsTheApplyOwed(t *testing.T) {
	useApplyRecord(t, applyCron)
	useCronRelease(t, "26.7.8", "opnsense")
	f, client := newFakeCron(t)
	f.seed(map[string]string{"description": "a [nd-template:t]", "command": "firmware poll"})
	f.getStatus = http.StatusInternalServerError

	res := runCron(t, client, cronPayload())
	if res.Success || f.writes() != 0 || f.reconfigures != 0 || !recordOwes(t)[applyCron] {
		t.Fatalf("result %+v writes %d reconfigures %d", res, f.writes(), f.reconfigures)
	}
}
