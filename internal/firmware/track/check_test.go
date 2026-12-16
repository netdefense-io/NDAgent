package track

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"
)

// The labels and their reasons as the contract lists them, spelled out rather
// than taken from check.go, so that a change there is a change here too.
var contractChecks = []struct {
	reason string
	labels []string
}{
	{"held_check_failed", []string{
		"api_not_configured", "record_unreadable", "record_missing", "record_write_failed",
		"settings_unreadable", "installed_release_unreadable", "repository_unreadable",
		"mirror_unreachable", "flavour_write_failed", "firmware_check_failed",
		"firmware_check_unusable", "catalog_unreadable", "plan_not_in_catalog",
		"ha_state_unreadable", "upgrade_state_unreadable", "agent_repository_unreadable",
		"disk_space_unreadable", "progress_log_unreadable", "update_request_error",
		"update_request_refused", "update_not_settled", "internal_error",
	}},
	{"held_release_folder_missing", []string{"folder_missing", "release_not_completed"}},
	{"held_firmware_busy", []string{
		"other_task_running", "backend_busy", "earlier_update_pending", "request_dropped", "no_time_to_retry", "no_time_left",
	}},
	{"held_unexpected_plan", []string{
		"mirror_series_mismatch", "abi_mismatch", "release_beyond_installed", "packages_added_or_removed",
		"sets_inconsistent", "plan_release_unreadable", "release_not_above_installed",
		"release_beyond_target", "other_series_offered", "upgrade_sets_unexpected",
		"changes_besides_upgrade", "no_hop", "reboot_not_allowed", "not_at_hop_start",
		"installed_release_changed", "upgrade_incomplete",
	}},
	{"held_reboot_pending", []string{"sets_pending", "upgrade_marker", "upgrade_staged"}},
	{"held_late_dispatch", []string{"dispatched_late", "time_used_up"}},
	{"held_insufficient_space", []string{"cache_space", "root_space", "ran_out_of_space"}},
	{"held_upgrade_aborted", []string{"backed_off", "upgrade_aborted"}},
}

func TestChecksAreTheContractsInOrder(t *testing.T) {
	var all []string
	for _, c := range contractChecks {
		all = append(all, c.labels...)
		if !equal(checksByReason[c.reason], c.labels) {
			t.Errorf("labels of %s: got %v, want %v", c.reason, checksByReason[c.reason], c.labels)
		}
		if !contains(heldReasons, c.reason) {
			t.Errorf("%s takes labels but is not a held reason", c.reason)
		}
	}
	if !equal(checks, all) {
		t.Errorf("checks: got %v, want %v", checks, all)
	}
	if len(checksByReason) != len(contractChecks) {
		t.Errorf("checksByReason has %d reasons, the contract %d", len(checksByReason), len(contractChecks))
	}
}

func TestEveryHoldPairsItsLabelWithItsReason(t *testing.T) {
	holds := []Hold{
		HeldAPINotConfigured, heldRecordUnreadable, heldRecordMissing, heldRecordWriteFailed,
		heldSettingsUnreadable, heldInstalledReleaseUnreadable, heldRepositoryUnreadable,
		heldMirrorUnreachable, heldFlavourWriteFailed, heldFirmwareCheckFailed,
		heldFirmwareCheckUnusable, heldCatalogUnreadable, heldPlanNotInCatalog,
		heldHAStateUnreadable, heldUpgradeStateUnreadable, heldAgentRepositoryUnreadable,
		heldDiskSpaceUnreadable, heldProgressLogUnreadable, heldUpdateRequestError,
		heldUpdateRequestRefused, heldUpdateNotSettled, heldInternalError,
		heldFolderMissing, heldReleaseNotCompleted,
		HeldOtherTaskRunning, heldBackendBusy, heldEarlierUpdatePending, heldRequestDropped, heldNoTimeToRetry, HeldNoTimeLeft,
		heldMirrorSeriesMismatch, heldABIMismatch, heldReleaseBeyondInstalled, heldPackagesAddedOrRemoved,
		heldSetsInconsistent, heldPlanReleaseUnreadable, heldReleaseNotAboveInstalled,
		heldReleaseBeyondTarget, heldOtherSeriesOffered, heldUpgradeSetsUnexpected,
		heldChangesBesidesUpgrade, heldNoHop, heldRebootNotAllowed, heldNotAtHopStart,
		heldInstalledReleaseChanged, heldUpgradeIncomplete,
		heldSetsPending, heldUpgradeMarker, heldUpgradeStaged,
		heldDispatchedLate, heldTimeUsedUp,
		heldCacheSpace, heldRootSpace, heldRanOutOfSpace,
		heldBackedOff, heldUpgradeAborted,
	}
	var labels []string
	for _, h := range holds {
		if !checkFits(h.Reason, h.Check) {
			t.Errorf("%+v: the label does not go with the reason", h)
		}
		labels = append(labels, h.Check)
	}
	if !equal(labels, checks) {
		t.Errorf("one hold per label, in order: got %v", labels)
	}
	for _, h := range []Hold{
		heldDowngradeRisk, heldUnsupportedEdition, heldCustomFlavour, heldTestMode,
		heldHAMember, heldAgentABIUnavailable, heldRevisionMismatch,
	} {
		if h.Check != "" || len(checksByReason[h.Reason]) != 0 {
			t.Errorf("%+v: a reason without labels", h)
		}
	}
}

func TestValidateResultCheck(t *testing.T) {
	base := `{"action":"enroll","track":"fast","outcome":"held","reason":"held_check_failed","drift":false,"reinstall_entries":0`
	cases := []struct {
		name, text, fault string
	}{
		{"a label of its reason", base + `,"check":"mirror_unreachable"}`, ""},
		{"no label", base + `}`, ""},
		{"an unknown label", base + `,"check":"mirror_down"}`, "bad_check"},
		{"an empty label", base + `,"check":""}`, "bad_check"},
		{"a label that is not a string", base + `,"check":1}`, "bad_check"},
		{"null", base + `,"check":null}`, "bad_check"},
		{"another reason's label", base + `,"check":"backend_busy"}`, "check_reason_mismatch"},
		{"a label beside a reason without labels",
			`{"action":"enroll","track":"fast","outcome":"held","reason":"held_custom_flavour","drift":false,"reinstall_entries":0,"check":"backend_busy"}`,
			"check_reason_mismatch"},
		{"a label beside a success",
			`{"action":"enroll","track":"fast","outcome":"success","reason":"enrolled","drift":false,"reinstall_entries":0,"check":"backend_busy"}`,
			"check_reason_mismatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := ValidateResult(c.text, &Expect{Action: ActionEnroll, Track: TrackFast})
			switch {
			case c.fault == "" && f != nil:
				t.Fatalf("refused: %v", f)
			case c.fault != "" && (f == nil || f.Kind != c.fault):
				t.Fatalf("got %v, want %s", f, c.fault)
			}
		})
	}
}

func TestResultCarriesTheCheckOnTheWire(t *testing.T) {
	out := Held(enrollPayload(TrackFast), HeldAPINotConfigured)
	want := `{"action":"enroll","track":"fast","outcome":"held","reason":"held_check_failed","drift":false,"reinstall_entries":0,"check":"api_not_configured"}`
	if out.Message != want {
		t.Fatalf("message %s, want %s", out.Message, want)
	}
}

// A label the contract refuses with its reason is a bug of the agent's; the
// answer still goes out, without the label.
func TestARefusedLabelIsDroppedNotTheAnswer(t *testing.T) {
	out := Held(enrollPayload(TrackFast), Hold{Reason: ReasonHeldCheckFailed, Check: CheckBackendBusy})
	want := `{"action":"enroll","track":"fast","outcome":"held","reason":"held_check_failed","drift":false,"reinstall_entries":0}`
	if out.Result == nil || out.Message != want {
		t.Fatalf("got %+v, want the message %s", out, want)
	}

	r := newRig(t)
	o := &op{in: Input{Payload: enrollPayload(TrackFast)}}
	out = r.eng.hold(o, Hold{Reason: ReasonHeldCustomFlavour, Check: CheckBackendBusy})
	if out.Result == nil || out.Result.Check != "" || out.Result.Reason != ReasonHeldCustomFlavour {
		t.Fatalf("got %+v, want held_custom_flavour without a label", out)
	}
}

// seenChecks is every label a test of this package saw a plan or an engine path
// answer with; TestMain fails a full run that leaves one out.
var seenChecks sync.Map

// noteCheck records the label of a result and fails a hold whose reason takes
// labels but that carries none: every path to such a reason names its check.
func noteCheck(t testing.TB, r *Result) {
	t.Helper()
	if r.Outcome == OutcomeHeld && len(checksByReason[r.Reason]) > 0 && r.Check == "" {
		t.Fatalf("a %s hold that names no check", r.Reason)
	}
	if r.Check != "" {
		seenChecks.Store(r.Check, true)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 && fullRun() {
		var missing []string
		for _, c := range checks {
			if c == CheckAPINotConfigured || c == CheckOtherTaskRunning || c == CheckNoTimeLeft {
				continue // the handler's holds, tested in internal/tasks
			}
			if _, ok := seenChecks.Load(c); !ok {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			fmt.Fprintf(os.Stderr, "FAIL: no test saw these checks answered: %v\n", missing)
			code = 1
		}
	}
	os.Exit(code)
}

// fullRun reports whether every test of the package ran: no -run, -skip or -list.
func fullRun() bool {
	for _, name := range []string{"test.run", "test.skip", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return false
		}
	}
	return true
}

// The paths no other test of the package reaches, each held to its literal label.

func TestEnroll_AnUnreadableRecordNamesIt(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(r.store.path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantHeld(t, r.run(enrollPayload(TrackFast)), "held_check_failed/record_unreadable")
}

func TestEnroll_AnUnreadableRepositoryFileNamesIt(t *testing.T) {
	r := newRig(t, func(d *simDevice) { d.repoBaseErr = errSim })
	wantHeld(t, r.run(enrollPayload(TrackFast)), "held_check_failed/repository_unreadable")
}

func TestEnroll_AMirrorOfAnotherSeriesNamesIt(t *testing.T) {
	r := newRig(t, func(d *simDevice) { d.series = "26.1" })
	wantHeld(t, r.run(enrollPayload(TrackFast)), "held_unexpected_plan/mirror_series_mismatch")
	if got := r.dev.writes(); len(got) != 0 {
		t.Errorf("writes %v: the hold comes before the pin", got)
	}
}

// A series upgrade that stage 0 left staged, on a box that has not rebooted, waits
// for that reboot: any reboot resumes it.
func TestMajorCrash_AStagedUpgradeWaitingForItsRebootNamesIt(t *testing.T) {
	r := hopRig(t)
	p := hopPayload(approveFinalHotfix)
	job := hopCutAt(t, r, p, "progress")
	r.dev.do(func(d *simDevice) {
		d.updating, d.hop.run = false, nil
		d.hop.markers = Markers{Base: true, Pkgs: true}
	})
	out, done := r.newEngine().Resolve(context.Background(), job, startedRow())
	if !done {
		t.Fatal("not resolved")
	}
	r.checkOutcome(p, out)
	wantHop(t, wantHeld(t, out, "held_reboot_pending/upgrade_staged"), NoteBootEnvironmentMade)
}

// A pin the reconcile has to write again names what stopped it, not a failed write.
func TestReconcile_ARepinThatCannotBeMadeNamesWhatStoppedIt(t *testing.T) {
	cases := map[string]struct {
		tweak func(*simDevice)
		held  string
	}{
		"a mirror that cannot be asked":  {func(d *simDevice) { d.unreachable = true }, "held_check_failed/mirror_unreachable"},
		"a repository file unreadable":   {func(d *simDevice) { d.repoBaseErr = errSim }, "held_check_failed/repository_unreadable"},
		"a flavour that cannot be saved": {func(d *simDevice) { d.setErr = errSim }, "held_check_failed/flavour_write_failed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := enrolledRig(t)
			r.dev.do(func(d *simDevice) { d.flavour = "" }) // reset outside NetDefense: a re-pin is due
			r.dev.do(tc.tweak)
			wantHeld(t, r.run(advancePayload(TrackFast, true, approve575)), tc.held)
		})
	}
}
