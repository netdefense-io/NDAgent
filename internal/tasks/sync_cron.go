package tasks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/netdefense-io/ndagent/internal/logging"
	"github.com/netdefense-io/ndagent/internal/opnapi"
)

// CRON manages OPNsense system cron jobs (System > Settings > Cron), one job
// per snippet. OPNsense mints a job's uuid, so a managed job is one whose
// description carries a [nd-template:<name>] tag and whose origin is cron; any
// other job is never touched. Each SYNC pairs the desired jobs with the tagged ones on the
// device: an identical job first, then one with the same description, and
// adds or deletes what is left. NetDefense adds no check of the command: the
// device's API decides, and a job it refuses fails the SYNC for that job only.

const (
	cronSnippetType = "CRON"
	cronItemType    = "cron"

	codeCronContentUnsupported = "CRON_CONTENT_UNSUPPORTED"
	codeCronAPIUnavailable     = "CRON_API_UNAVAILABLE"
	codeCronVersionUnsupported = "CRON_VERSION_UNSUPPORTED"
	codeCronRejectedByDevice   = "CRON_REJECTED_BY_DEVICE"
)

// The release that renders cron jobs as the content means them: one parameter
// per line from 26.1.7, and 26.1.8 fixed the line between jobs that 26.1.7
// dropped. Business Edition 26.4.1 is the first built on 26.1.8 or later
// (on 26.1.9). A release of unknown edition must meet both.
const (
	cronFloorMajor, cronFloorMinor, cronFloorPatch                         = 26, 1, 8
	cronBusinessFloorMajor, cronBusinessFloorMinor, cronBusinessFloorPatch = 26, 4, 1
)

// cronInstalledRelease reads the device's release; a test replaces it.
var cronInstalledRelease = func(ctx context.Context, client *opnapi.Client) (opnapi.ProductRelease, error) {
	return client.InstalledRelease(ctx)
}

// cronSnippetContent is the strict typed form of a CRON snippet's content.
type cronSnippetContent struct {
	Description *string  `json:"description"`
	Enabled     *bool    `json:"enabled"`
	Command     *string  `json:"command"`
	Parameters  []string `json:"parameters"`
	Minutes     *string  `json:"minutes"`
	Hours       *string  `json:"hours"`
	Days        *string  `json:"days"`
	Months      *string  `json:"months"`
	Weekdays    *string  `json:"weekdays"`
}

// cronDesired is one desired job: the full body every write sends, and where
// it came from.
type cronDesired struct {
	Description string // without the tags
	Body        map[string]string
	SnippetName string
}

func (d cronDesired) label() string {
	if d.SnippetName != "" {
		return fmt.Sprintf("Cron job %q (snippet %q)", d.Description, d.SnippetName)
	}
	return fmt.Sprintf("Cron job %q", d.Description)
}

// cronValue is the content's value, or OPNsense's model default when the
// content leaves the key out.
func cronValue(v *string, def string) string {
	if v == nil {
		return def
	}
	return *v
}

// parseAPICron extracts every CRON snippet. Any snippet that cannot be read
// fails the whole family, which then deletes nothing.
func parseAPICron(payload map[string]interface{}) ([]cronDesired, error) {
	snippetsRaw, ok := payload["snippets"]
	if !ok {
		return nil, nil
	}
	snippetsArray, ok := snippetsRaw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("snippets must be an array")
	}
	var jobs []cronDesired
	for idx, s := range snippetsArray {
		snippetMap, ok := s.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("snippet at index %d must be an object", idx)
		}
		if ct, _ := snippetMap["config_type"].(string); ct != cronSnippetType {
			continue
		}
		label := snippetLabel(cronItemType, snippetMap, idx)

		var templates []string
		if names, ok := snippetMap["template_name"].([]interface{}); ok {
			for _, t := range names {
				if ts, ok := t.(string); ok && ts != "" {
					templates = append(templates, ts)
				}
			}
		}
		// The template tag is what makes the job NetDefense's: without one
		// the job would be created as a hand-made one on every SYNC.
		if len(templates) == 0 {
			return nil, fmt.Errorf("%s: no template name, so the job could not be marked as managed", label)
		}

		content, _ := snippetMap["content"].(string)
		if content == "" {
			return nil, fmt.Errorf("%s: missing content", label)
		}
		var parsed cronSnippetContent
		dec := json.NewDecoder(strings.NewReader(content))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&parsed); err != nil {
			return nil, fmt.Errorf("%s: invalid content: %v", label, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, fmt.Errorf("%s: invalid content: trailing data after the JSON object", label)
		}
		if parsed.Description == nil || opnapi.StripTemplateTags(*parsed.Description) == "" {
			return nil, fmt.Errorf("%s: missing required field: description", label)
		}
		if parsed.Command == nil || *parsed.Command == "" {
			return nil, fmt.Errorf("%s: missing required field: command", label)
		}

		// One line per argument on the device: an empty argument or one
		// holding a line break would not read back as written.
		for _, p := range parsed.Parameters {
			if strings.TrimSpace(p) == "" || strings.ContainsAny(p, "\r\n") {
				return nil, fmt.Errorf("%s: invalid content: a parameter must be non-empty and on one line", label)
			}
		}

		enabled := parsed.Enabled != nil && *parsed.Enabled
		name, _ := snippetMap["snippet_name"].(string)
		jobs = append(jobs, cronDesired{
			Description: opnapi.StripTemplateTags(*parsed.Description),
			SnippetName: name,
			Body: map[string]string{
				"origin":      "cron",
				"enabled":     boolWire(enabled),
				"minutes":     cronValue(parsed.Minutes, "0"),
				"hours":       cronValue(parsed.Hours, "0"),
				"days":        cronValue(parsed.Days, "*"),
				"months":      cronValue(parsed.Months, "*"),
				"weekdays":    cronValue(parsed.Weekdays, "*"),
				"who":         "root",
				"command":     *parsed.Command,
				"parameters":  strings.Join(parsed.Parameters, "\n"),
				"description": withTemplateTags(*parsed.Description, templates),
			},
		})
	}
	return jobs, nil
}

// cronJobMatches reports whether the device's job holds every value of body.
func cronJobMatches(body, values map[string]string) bool {
	for _, field := range opnapi.CronJobFields {
		if body[field] != values[field] {
			return false
		}
	}
	return true
}

// cronFloorRefusal is the message refusing a create or update on this
// release, or "" when the release renders jobs as the content means them.
func cronFloorRefusal(release opnapi.ProductRelease, err error) string {
	community := fmt.Sprintf("%d.%d.%d", cronFloorMajor, cronFloorMinor, cronFloorPatch)
	business := fmt.Sprintf("Business Edition %d.%d.%d", cronBusinessFloorMajor, cronBusinessFloorMinor, cronBusinessFloorPatch)
	if err != nil {
		return fmt.Sprintf("the OPNsense release could not be read (%v); cron jobs need OPNsense %s or %s", err, community, business)
	}
	switch release.Edition() {
	case opnapi.EditionCommunity:
		if release.AtLeast(cronFloorMajor, cronFloorMinor, cronFloorPatch) {
			return ""
		}
		return fmt.Sprintf("OPNsense %s is below %s, the first release that runs cron job parameters as given", release.Label(), community)
	case opnapi.EditionBusiness:
		if release.AtLeast(cronBusinessFloorMajor, cronBusinessFloorMinor, cronBusinessFloorPatch) {
			return ""
		}
		return fmt.Sprintf("OPNsense %s is below %s, the first release that runs cron job parameters as given", release.Label(), business)
	}
	if release.AtLeast(cronBusinessFloorMajor, cronBusinessFloorMinor, cronBusinessFloorPatch) {
		return ""
	}
	return fmt.Sprintf("OPNsense %s is below %s and %s, the first releases that run cron job parameters as given", release.Label(), community, business)
}

// cronRun collects one SYNC's CRON results.
type cronRun struct {
	results []SyncAPIItemResult
	errors  []string
}

func (r *cronRun) ok(item SyncAPIItemResult) {
	item.Type, item.Status = cronItemType, "success"
	r.results = append(r.results, item)
}

func (r *cronRun) fail(item SyncAPIItemResult, msg string) {
	item.Type, item.Status, item.Error = cronItemType, "error", msg
	r.results = append(r.results, item)
	r.errors = append(r.errors, msg)
}

func (r *cronRun) result() SyncAPIResult {
	return SyncAPIResult{Success: len(r.errors) == 0, Results: r.results, Errors: r.errors}
}

// executeSyncCron brings the device's managed cron jobs to desired.
func executeSyncCron(ctx context.Context, client *opnapi.Client, desired []cronDesired) SyncAPIResult {
	log := logging.Named("SYNC_API")
	run := &cronRun{}

	listed, err := client.ListCronJobs(ctx)
	if err != nil {
		if opnapi.IsNotFound(err) && len(desired) == 0 {
			return SyncAPIResult{Success: true}
		}
		run.fail(SyncAPIItemResult{Name: "cron jobs", Action: "list", Code: codeCronAPIUnavailable},
			fmt.Sprintf("Cron jobs: the device's cron jobs could not be read, so none was written or deleted: %v", err))
		return run.result()
	}
	var live []opnapi.CronJob
	for _, job := range listed {
		if !opnapi.IsManagedByDescription(job.Values["description"]) {
			continue
		}
		full, err := client.GetCronJob(ctx, job.UUID)
		if err != nil {
			run.fail(SyncAPIItemResult{UUID: job.UUID, Name: opnapi.StripTemplateTags(job.Values["description"]), Action: "read", Code: codeCronAPIUnavailable},
				fmt.Sprintf("Cron jobs: managed job %s could not be read, so none was written or deleted: %v", job.UUID, err))
			return run.result()
		}
		// A job another service registered stays its own, tag or not:
		// OPNsense refuses to delete it, and a write would take it over.
		if full.Values["origin"] != "cron" {
			continue
		}
		live = append(live, full)
	}

	owed := applyOwedFrom(ctx)
	if len(desired) == 0 && len(live) == 0 {
		owed.unused(applyCron)
	}

	// Pair each desired job with a live one: an identical job first, then one
	// with the same description. A desired job keeps its partner even when
	// its write is refused, so the sweep never deletes it.
	partner := make([]int, len(desired))
	taken := make([]bool, len(live))
	for i := range partner {
		partner[i] = -1
	}
	pair := func(match func(d cronDesired, job opnapi.CronJob) bool) {
		for i, d := range desired {
			if partner[i] >= 0 {
				continue
			}
			for j, job := range live {
				if !taken[j] && match(d, job) {
					partner[i], taken[j] = j, true
					break
				}
			}
		}
	}
	pair(func(d cronDesired, job opnapi.CronJob) bool { return cronJobMatches(d.Body, job.Values) })
	pair(func(d cronDesired, job opnapi.CronJob) bool {
		return opnapi.StripTemplateTags(job.Values["description"]) == d.Description
	})

	var floorMsg string
	floorRead := false
	floor := func() string {
		if !floorRead {
			release, err := cronInstalledRelease(ctx, client)
			floorMsg, floorRead = cronFloorRefusal(release, err), true
		}
		return floorMsg
	}

	for i, d := range desired {
		item := SyncAPIItemResult{Name: d.Description}
		if partner[i] >= 0 {
			job := live[partner[i]]
			item.UUID = job.UUID
			if cronJobMatches(d.Body, job.Values) {
				item.Action = "unchanged"
				run.ok(item)
				continue
			}
			item.Action = "updated"
		} else {
			item.Action = "created"
		}
		if msg := floor(); msg != "" {
			item.Code = codeCronVersionUnsupported
			run.fail(item, fmt.Sprintf("%s: not written: %s", d.label(), msg))
			continue
		}
		if item.Action == "updated" {
			err = client.SetCronJob(ctx, item.UUID, d.Body)
		} else {
			item.UUID, err = client.AddCronJob(ctx, d.Body)
		}
		if err == nil {
			run.ok(item)
			continue
		}
		if refused, ok := validationFailure(err); ok {
			item.Code = codeCronRejectedByDevice
			run.fail(item, fmt.Sprintf("%s: refused by the device: %s", d.label(), strings.Join(refused.Messages(), "; ")))
		} else {
			run.fail(item, fmt.Sprintf("%s: %v", d.label(), err))
		}
	}

	// Sweep: a managed job no desired job claimed. Deletes need no floor.
	for j, job := range live {
		if taken[j] {
			continue
		}
		item := SyncAPIItemResult{UUID: job.UUID, Name: opnapi.StripTemplateTags(job.Values["description"]), Action: "deleted"}
		if err := client.DeleteCronJob(ctx, job.UUID); err != nil {
			run.fail(item, fmt.Sprintf("Cron job %q (%s): delete failed: %v", item.Name, job.UUID, err))
			continue
		}
		run.ok(item)
	}

	// Reconfigure once, only when this SYNC wrote to cron or an earlier one
	// left the apply owed: it restarts cron.
	if apply, owedOnly := owed.due(applyCron); !apply {
		log.Debug("Cron: nothing written and no apply owed; reconfigure skipped")
	} else if err := client.ReconfigureCron(ctx); err != nil {
		msg := fmt.Sprintf("Cron reconfigure: %v", err)
		run.results = append(run.results, SyncAPIItemResult{Type: "cron_apply", Name: "reconfigure", Action: "apply", Status: "error", Error: msg})
		run.errors = append(run.errors, msg)
	} else {
		owed.applied(applyCron)
		run.results = append(run.results, appliedItem("cron_apply", "reconfigure", owedOnly))
	}
	return run.result()
}

// syncCronFromPayload parses and applies the CRON snippets. Content that
// cannot be read fails this family only, with nothing written or deleted.
func syncCronFromPayload(ctx context.Context, client *opnapi.Client, payload map[string]interface{}) SyncAPIResult {
	desired, err := parseAPICron(payload)
	if err != nil {
		msg := fmt.Sprintf("Failed to parse cron: %v", err)
		return SyncAPIResult{
			Success: false,
			Results: []SyncAPIItemResult{{Type: cronItemType, Name: "cron", Action: "parse", Status: "error", Code: codeCronContentUnsupported, Error: msg}},
			Errors:  []string{msg},
		}
	}
	return executeSyncCron(ctx, client, desired)
}

// pullCron returns the cron job whose description, without template tags, is
// name, in the CRON snippet's form. Any job is pulled, managed or not; more
// than one with that description is an error.
func pullCron(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, error) {
	listed, err := client.ListCronJobs(ctx)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, job := range listed {
		if opnapi.StripTemplateTags(job.Values["description"]) == name {
			found = append(found, job.UUID)
		}
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("%d cron jobs are described %q; give each a distinct description", len(found), name)
	}
	job, err := client.GetCronJob(ctx, found[0])
	if err != nil {
		return nil, err
	}
	v := job.Values
	parameters := []string{}
	if v["parameters"] != "" {
		parameters = strings.Split(v["parameters"], "\n")
	}
	return map[string]interface{}{
		"description": opnapi.StripTemplateTags(v["description"]),
		"enabled":     v["enabled"] == "1",
		"command":     v["command"],
		"parameters":  parameters,
		"minutes":     v["minutes"],
		"hours":       v["hours"],
		"days":        v["days"],
		"months":      v["months"],
		"weekdays":    v["weekdays"],
	}, nil
}
