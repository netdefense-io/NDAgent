package track

// A held answer can say which check failed: the result's optional `check` key,
// one label of a closed set, each label going with one held reason. Only the
// reasons that more than one check can lead to have labels; the others say all
// there is to say. Like the reasons, the labels and their order are the
// contract's (FIRMWARE_TRACK_CHECKS and FIRMWARE_TRACK_CHECKS_BY_REASON in
// NDDataModels), and a label never carries a name or a value from the device.

// The labels, by the reason they go with.
const (
	// ReasonHeldCheckFailed
	CheckAPINotConfigured           = "api_not_configured"
	CheckRecordUnreadable           = "record_unreadable"
	CheckRecordMissing              = "record_missing"
	CheckRecordWriteFailed          = "record_write_failed"
	CheckSettingsUnreadable         = "settings_unreadable"
	CheckInstalledReleaseUnreadable = "installed_release_unreadable"
	CheckRepositoryUnreadable       = "repository_unreadable"
	CheckMirrorUnreachable          = "mirror_unreachable"
	CheckFlavourWriteFailed         = "flavour_write_failed"
	CheckFirmwareCheckFailed        = "firmware_check_failed"
	CheckFirmwareCheckUnusable      = "firmware_check_unusable"
	CheckCatalogUnreadable          = "catalog_unreadable"
	CheckPlanNotInCatalog           = "plan_not_in_catalog"
	CheckHAStateUnreadable          = "ha_state_unreadable"
	CheckUpgradeStateUnreadable     = "upgrade_state_unreadable"
	CheckAgentRepositoryUnreadable  = "agent_repository_unreadable"
	CheckDiskSpaceUnreadable        = "disk_space_unreadable"
	CheckProgressLogUnreadable      = "progress_log_unreadable"
	CheckUpdateRequestError         = "update_request_error"
	CheckUpdateRequestRefused       = "update_request_refused"
	CheckUpdateNotSettled           = "update_not_settled"
	CheckInternalError              = "internal_error"
	// ReasonHeldReleaseFolderMissing
	CheckFolderMissing       = "folder_missing"
	CheckReleaseNotCompleted = "release_not_completed"
	// ReasonHeldFirmwareBusy
	CheckOtherTaskRunning     = "other_task_running"
	CheckBackendBusy          = "backend_busy"
	CheckEarlierUpdatePending = "earlier_update_pending"
	CheckRequestDropped       = "request_dropped"
	CheckNoTimeToRetry        = "no_time_to_retry"
	CheckNoTimeLeft           = "no_time_left"
	// ReasonHeldUnexpectedPlan
	CheckMirrorSeriesMismatch     = "mirror_series_mismatch"
	CheckABIMismatch              = "abi_mismatch"
	CheckReleaseBeyondInstalled   = "release_beyond_installed"
	CheckPackagesAddedOrRemoved   = "packages_added_or_removed"
	CheckSetsInconsistent         = "sets_inconsistent"
	CheckPlanReleaseUnreadable    = "plan_release_unreadable"
	CheckReleaseNotAboveInstalled = "release_not_above_installed"
	CheckReleaseBeyondTarget      = "release_beyond_target"
	CheckOtherSeriesOffered       = "other_series_offered"
	CheckUpgradeSetsUnexpected    = "upgrade_sets_unexpected"
	CheckChangesBesidesUpgrade    = "changes_besides_upgrade"
	CheckNoHop                    = "no_hop"
	CheckRebootNotAllowed         = "reboot_not_allowed"
	CheckNotAtHopStart            = "not_at_hop_start"
	CheckInstalledReleaseChanged  = "installed_release_changed"
	CheckUpgradeIncomplete        = "upgrade_incomplete"
	// ReasonHeldRebootPending
	CheckSetsPending   = "sets_pending"
	CheckUpgradeMarker = "upgrade_marker"
	CheckUpgradeStaged = "upgrade_staged"
	// ReasonHeldLateDispatch
	CheckDispatchedLate = "dispatched_late"
	CheckTimeUsedUp     = "time_used_up"
	// ReasonHeldInsufficientSpace
	CheckCacheSpace    = "cache_space"
	CheckRootSpace     = "root_space"
	CheckRanOutOfSpace = "ran_out_of_space"
	// ReasonHeldUpgradeAborted
	CheckBackedOff      = "backed_off"
	CheckUpgradeAborted = "upgrade_aborted"
)

var (
	// checks is FIRMWARE_TRACK_CHECKS, in its order.
	checks = []string{
		CheckAPINotConfigured, CheckRecordUnreadable, CheckRecordMissing, CheckRecordWriteFailed, CheckSettingsUnreadable, CheckInstalledReleaseUnreadable, CheckRepositoryUnreadable, CheckMirrorUnreachable, CheckFlavourWriteFailed, CheckFirmwareCheckFailed, CheckFirmwareCheckUnusable, CheckCatalogUnreadable, CheckPlanNotInCatalog, CheckHAStateUnreadable, CheckUpgradeStateUnreadable, CheckAgentRepositoryUnreadable, CheckDiskSpaceUnreadable, CheckProgressLogUnreadable, CheckUpdateRequestError, CheckUpdateRequestRefused, CheckUpdateNotSettled, CheckInternalError,
		CheckFolderMissing, CheckReleaseNotCompleted,
		CheckOtherTaskRunning, CheckBackendBusy, CheckEarlierUpdatePending, CheckRequestDropped, CheckNoTimeToRetry, CheckNoTimeLeft,
		CheckMirrorSeriesMismatch, CheckABIMismatch, CheckReleaseBeyondInstalled, CheckPackagesAddedOrRemoved, CheckSetsInconsistent, CheckPlanReleaseUnreadable, CheckReleaseNotAboveInstalled, CheckReleaseBeyondTarget, CheckOtherSeriesOffered, CheckUpgradeSetsUnexpected, CheckChangesBesidesUpgrade, CheckNoHop, CheckRebootNotAllowed, CheckNotAtHopStart, CheckInstalledReleaseChanged, CheckUpgradeIncomplete,
		CheckSetsPending, CheckUpgradeMarker, CheckUpgradeStaged,
		CheckDispatchedLate, CheckTimeUsedUp,
		CheckCacheSpace, CheckRootSpace, CheckRanOutOfSpace,
		CheckBackedOff, CheckUpgradeAborted,
	}

	// checksByReason is FIRMWARE_TRACK_CHECKS_BY_REASON: the labels each reason takes.
	checksByReason = map[string][]string{
		ReasonHeldCheckFailed:          {CheckAPINotConfigured, CheckRecordUnreadable, CheckRecordMissing, CheckRecordWriteFailed, CheckSettingsUnreadable, CheckInstalledReleaseUnreadable, CheckRepositoryUnreadable, CheckMirrorUnreachable, CheckFlavourWriteFailed, CheckFirmwareCheckFailed, CheckFirmwareCheckUnusable, CheckCatalogUnreadable, CheckPlanNotInCatalog, CheckHAStateUnreadable, CheckUpgradeStateUnreadable, CheckAgentRepositoryUnreadable, CheckDiskSpaceUnreadable, CheckProgressLogUnreadable, CheckUpdateRequestError, CheckUpdateRequestRefused, CheckUpdateNotSettled, CheckInternalError},
		ReasonHeldReleaseFolderMissing: {CheckFolderMissing, CheckReleaseNotCompleted},
		ReasonHeldFirmwareBusy:         {CheckOtherTaskRunning, CheckBackendBusy, CheckEarlierUpdatePending, CheckRequestDropped, CheckNoTimeToRetry, CheckNoTimeLeft},
		ReasonHeldUnexpectedPlan:       {CheckMirrorSeriesMismatch, CheckABIMismatch, CheckReleaseBeyondInstalled, CheckPackagesAddedOrRemoved, CheckSetsInconsistent, CheckPlanReleaseUnreadable, CheckReleaseNotAboveInstalled, CheckReleaseBeyondTarget, CheckOtherSeriesOffered, CheckUpgradeSetsUnexpected, CheckChangesBesidesUpgrade, CheckNoHop, CheckRebootNotAllowed, CheckNotAtHopStart, CheckInstalledReleaseChanged, CheckUpgradeIncomplete},
		ReasonHeldRebootPending:        {CheckSetsPending, CheckUpgradeMarker, CheckUpgradeStaged},
		ReasonHeldLateDispatch:         {CheckDispatchedLate, CheckTimeUsedUp},
		ReasonHeldInsufficientSpace:    {CheckCacheSpace, CheckRootSpace, CheckRanOutOfSpace},
		ReasonHeldUpgradeAborted:       {CheckBackedOff, CheckUpgradeAborted},
	}
)

// ValidCheck reports whether s is a label of the closed set.
func ValidCheck(s string) bool { return contains(checks, s) }

// checkFits reports whether label goes with reason.
func checkFits(reason, label string) bool { return contains(checksByReason[reason], label) }

// Hold is a held answer: the reason and, for a reason with labels, the check that
// led to it. Reason and label travel together so that a helper passing the hold
// along cannot pair a label with another reason.
type Hold struct {
	Reason string
	Check  string
}

// The holds, one per label, named after it. The exported ones are the
// handler's (internal/tasks), which holds before the engine runs.
var (
	HeldAPINotConfigured           = Hold{ReasonHeldCheckFailed, CheckAPINotConfigured}
	heldRecordUnreadable           = Hold{ReasonHeldCheckFailed, CheckRecordUnreadable}
	heldRecordMissing              = Hold{ReasonHeldCheckFailed, CheckRecordMissing}
	heldRecordWriteFailed          = Hold{ReasonHeldCheckFailed, CheckRecordWriteFailed}
	heldSettingsUnreadable         = Hold{ReasonHeldCheckFailed, CheckSettingsUnreadable}
	heldInstalledReleaseUnreadable = Hold{ReasonHeldCheckFailed, CheckInstalledReleaseUnreadable}
	heldRepositoryUnreadable       = Hold{ReasonHeldCheckFailed, CheckRepositoryUnreadable}
	heldMirrorUnreachable          = Hold{ReasonHeldCheckFailed, CheckMirrorUnreachable}
	heldFlavourWriteFailed         = Hold{ReasonHeldCheckFailed, CheckFlavourWriteFailed}
	heldFirmwareCheckFailed        = Hold{ReasonHeldCheckFailed, CheckFirmwareCheckFailed}
	heldFirmwareCheckUnusable      = Hold{ReasonHeldCheckFailed, CheckFirmwareCheckUnusable}
	heldCatalogUnreadable          = Hold{ReasonHeldCheckFailed, CheckCatalogUnreadable}
	heldPlanNotInCatalog           = Hold{ReasonHeldCheckFailed, CheckPlanNotInCatalog}
	heldHAStateUnreadable          = Hold{ReasonHeldCheckFailed, CheckHAStateUnreadable}
	heldUpgradeStateUnreadable     = Hold{ReasonHeldCheckFailed, CheckUpgradeStateUnreadable}
	heldAgentRepositoryUnreadable  = Hold{ReasonHeldCheckFailed, CheckAgentRepositoryUnreadable}
	heldDiskSpaceUnreadable        = Hold{ReasonHeldCheckFailed, CheckDiskSpaceUnreadable}
	heldProgressLogUnreadable      = Hold{ReasonHeldCheckFailed, CheckProgressLogUnreadable}
	heldUpdateRequestError         = Hold{ReasonHeldCheckFailed, CheckUpdateRequestError}
	heldUpdateRequestRefused       = Hold{ReasonHeldCheckFailed, CheckUpdateRequestRefused}
	heldUpdateNotSettled           = Hold{ReasonHeldCheckFailed, CheckUpdateNotSettled}
	heldInternalError              = Hold{ReasonHeldCheckFailed, CheckInternalError}
	heldFolderMissing              = Hold{ReasonHeldReleaseFolderMissing, CheckFolderMissing}
	heldReleaseNotCompleted        = Hold{ReasonHeldReleaseFolderMissing, CheckReleaseNotCompleted}
	HeldOtherTaskRunning           = Hold{ReasonHeldFirmwareBusy, CheckOtherTaskRunning}
	HeldNoTimeLeft                 = Hold{ReasonHeldFirmwareBusy, CheckNoTimeLeft}
	heldBackendBusy                = Hold{ReasonHeldFirmwareBusy, CheckBackendBusy}
	heldEarlierUpdatePending       = Hold{ReasonHeldFirmwareBusy, CheckEarlierUpdatePending}
	heldRequestDropped             = Hold{ReasonHeldFirmwareBusy, CheckRequestDropped}
	heldNoTimeToRetry              = Hold{ReasonHeldFirmwareBusy, CheckNoTimeToRetry}
	heldMirrorSeriesMismatch       = Hold{ReasonHeldUnexpectedPlan, CheckMirrorSeriesMismatch}
	heldABIMismatch                = Hold{ReasonHeldUnexpectedPlan, CheckABIMismatch}
	heldReleaseBeyondInstalled     = Hold{ReasonHeldUnexpectedPlan, CheckReleaseBeyondInstalled}
	heldPackagesAddedOrRemoved     = Hold{ReasonHeldUnexpectedPlan, CheckPackagesAddedOrRemoved}
	heldSetsInconsistent           = Hold{ReasonHeldUnexpectedPlan, CheckSetsInconsistent}
	heldPlanReleaseUnreadable      = Hold{ReasonHeldUnexpectedPlan, CheckPlanReleaseUnreadable}
	heldReleaseNotAboveInstalled   = Hold{ReasonHeldUnexpectedPlan, CheckReleaseNotAboveInstalled}
	heldReleaseBeyondTarget        = Hold{ReasonHeldUnexpectedPlan, CheckReleaseBeyondTarget}
	heldOtherSeriesOffered         = Hold{ReasonHeldUnexpectedPlan, CheckOtherSeriesOffered}
	heldUpgradeSetsUnexpected      = Hold{ReasonHeldUnexpectedPlan, CheckUpgradeSetsUnexpected}
	heldChangesBesidesUpgrade      = Hold{ReasonHeldUnexpectedPlan, CheckChangesBesidesUpgrade}
	heldNoHop                      = Hold{ReasonHeldUnexpectedPlan, CheckNoHop}
	heldRebootNotAllowed           = Hold{ReasonHeldUnexpectedPlan, CheckRebootNotAllowed}
	heldNotAtHopStart              = Hold{ReasonHeldUnexpectedPlan, CheckNotAtHopStart}
	heldInstalledReleaseChanged    = Hold{ReasonHeldUnexpectedPlan, CheckInstalledReleaseChanged}
	heldUpgradeIncomplete          = Hold{ReasonHeldUnexpectedPlan, CheckUpgradeIncomplete}
	heldSetsPending                = Hold{ReasonHeldRebootPending, CheckSetsPending}
	heldUpgradeMarker              = Hold{ReasonHeldRebootPending, CheckUpgradeMarker}
	heldUpgradeStaged              = Hold{ReasonHeldRebootPending, CheckUpgradeStaged}
	heldDispatchedLate             = Hold{ReasonHeldLateDispatch, CheckDispatchedLate}
	heldTimeUsedUp                 = Hold{ReasonHeldLateDispatch, CheckTimeUsedUp}
	heldCacheSpace                 = Hold{ReasonHeldInsufficientSpace, CheckCacheSpace}
	heldRootSpace                  = Hold{ReasonHeldInsufficientSpace, CheckRootSpace}
	heldRanOutOfSpace              = Hold{ReasonHeldInsufficientSpace, CheckRanOutOfSpace}
	heldBackedOff                  = Hold{ReasonHeldUpgradeAborted, CheckBackedOff}
	heldUpgradeAborted             = Hold{ReasonHeldUpgradeAborted, CheckUpgradeAborted}

	// The holds of the reasons that take no label.
	heldDowngradeRisk       = Hold{Reason: ReasonHeldDowngradeRisk}
	heldUnsupportedEdition  = Hold{Reason: ReasonHeldUnsupportedEdition}
	heldCustomFlavour       = Hold{Reason: ReasonHeldCustomFlavour}
	heldTestMode            = Hold{Reason: ReasonHeldTestMode}
	heldHAMember            = Hold{Reason: ReasonHeldHAMember}
	heldAgentABIUnavailable = Hold{Reason: ReasonHeldAgentABIUnavailable}
	heldRevisionMismatch    = Hold{Reason: ReasonHeldRevisionMismatch}
)
