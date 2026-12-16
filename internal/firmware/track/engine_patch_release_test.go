package track

import (
	"regexp"
	"strings"
	"testing"
)

// patchReleaseName matches any name carrying a patch release.
var patchReleaseName = regexp.MustCompile(`[0-9]p[1-9]`)

// onPatchRelease puts the device on 26.7.3p1: an OPNsense patch release,
// installed in place from the 26.7.3 directory, which holds it.
func onPatchRelease(d *simDevice) {
	d.core = "26.7.3p1"
	d.pkgs["opnsense"] = "26.7.3p1"
	c := d.folders["26.7.3"]
	c.core = "26.7.3p1"
	d.folders["26.7.3"] = c
}

func noPatchReleaseProbed(t *testing.T, d *simDevice) {
	t.Helper()
	for _, c := range d.Calls() {
		if strings.HasPrefix(c, "probe ") && patchReleaseName.MatchString(c) {
			t.Errorf("a name carrying a patch release was probed: %s", c)
		}
	}
	for _, w := range d.writes() {
		if patchReleaseName.MatchString(w) {
			t.Errorf("a pin naming a patch release was written: %s", w)
		}
	}
}

func TestPatchRelease_EnrollPinsTheReleasesDirectoryAndReportsIt(t *testing.T) {
	r := newRig(t, onPatchRelease)
	res := wantResult(t, r.run(enrollPayload(TrackFast)), OutcomeSuccess, ReasonEnrolled)
	wantVersions(t, res, "26.7.3p1", "26.7.3p1", "", "26.7.3")
	if got := r.dev.Flavour(); got != "26.7/MINT/26.7.3/latest" {
		t.Fatalf("flavour %q", got)
	}
	noPatchReleaseProbed(t, r.dev)
}

func TestPatchRelease_UnenrollRestoresTheSetting(t *testing.T) {
	r := newRig(t, onPatchRelease)
	enrolled(t, r)
	res := wantResult(t, r.run(unenrollPayload(TrackFast)), OutcomeSuccess, ReasonUnenrolled)
	wantVersions(t, res, "26.7.3p1", "26.7.3p1", "", "")
	if r.dev.Flavour() != "" {
		t.Fatalf("flavour %q, want the default", r.dev.Flavour())
	}
}

// A record that holds the patch release as its pinned version is still
// answered with the directory.
func TestPatchRelease_ARecordHoldingThePatchReleaseIsAnsweredWithTheDirectory(t *testing.T) {
	r := newRig(t, onPatchRelease)
	enrolled(t, r)
	if _, err := r.store.Update(func(s *State) { s.PinnedVersion = "26.7.3p1" }); err != nil {
		t.Fatal(err)
	}
	res := wantResult(t, r.run(advancePayload(TrackFast, true, map[string]string{"26.7": "26.7.3"})), OutcomeNoop, ReasonAtOrAboveTarget)
	wantVersions(t, res, "26.7.3p1", "26.7.3p1", "26.7.3", "26.7.3")
	// The installed release shares the target's x.y.z: the forced check decided.
	if r.dev.count("check") != 1 {
		t.Errorf("checks: %d", r.dev.count("check"))
	}
}

// A later patch release in the pinned directory is an update, not at_or_above_target.
func TestPatchRelease_ALaterPatchReleaseInTheTargetsDirectoryIsAnUpdate(t *testing.T) {
	r := newRig(t, onlyHotfixes, onPatchRelease)
	enrolled(t, r)
	r.dev.do(func(d *simDevice) {
		c := d.folders["26.7.3"]
		c.core = "26.7.3p2"
		d.folders["26.7.3"] = c
	})
	res := wantResult(t, r.run(advancePayload(TrackFast, true, map[string]string{"26.7": "26.7.3"})), OutcomeSuccess, ReasonApplied)
	wantVersions(t, res, "26.7.3p1", "26.7.3p2", "26.7.3", "26.7.3")
	if len(r.dev.writes()) != 0 {
		t.Errorf("the pin moved: %v", r.dev.writes())
	}
	noPatchReleaseProbed(t, r.dev)
}

func TestPatchRelease_AdvanceToTheNextRelease(t *testing.T) {
	r := newRig(t, onlyHotfixes, onPatchRelease, func(d *simDevice) {
		c := d.folders["26.7.4"]
		c.update = "26.7.3" // base and kernel stay: the run needs no reboot
		d.folders["26.7.4"] = c
	})
	enrolled(t, r)
	res := wantResult(t, r.run(advancePayload(TrackFast, true, map[string]string{"26.7": "26.7.4"})), OutcomeSuccess, ReasonApplied)
	wantVersions(t, res, "26.7.3p1", "26.7.4_1", "26.7.4", "26.7.4_1")
	if got := r.dev.Flavour(); got != "26.7/MINT/26.7.4/latest" {
		t.Fatalf("flavour %q", got)
	}
	noPatchReleaseProbed(t, r.dev)
}
