{#
 # Copyright (C) 2024 NetDefense
 #
 # Licensed under the Apache License, Version 2.0 (the "License");
 # you may not use this file except in compliance with the License.
 # You may obtain a copy of the License at
 #
 #     http://www.apache.org/licenses/LICENSE-2.0
 #
 # Unless required by applicable law or agreed to in writing, software
 # distributed under the License is distributed on an "AS IS" BASIS,
 # WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 # See the License for the specific language governing permissions and
 # limitations under the License.
 #}

<style>
    /* Minimal theme-compatible styles - no hardcoded colors */
    .nd-enable-section.disabled {
        opacity: 0.6;
        pointer-events: none;
    }
    .nd-btn-group .btn {
        margin-right: 10px;
    }
    /* Ensure warning buttons have readable text */
    .btn-warning {
        color: #fff !important;
    }
    /* Validation error highlighting */
    .has-error input,
    .has-error select {
        border-color: #a94442 !important;
        box-shadow: inset 0 1px 1px rgba(0,0,0,.075), 0 0 6px #ce8483 !important;
    }
    /* Advanced-settings group headers. Separation comes from typography and a
       neutral-gray rule rather than a fill, so the row reads correctly in both
       the light and dark OPNsense themes. The transparent background overrides
       table-striped, which would otherwise tint every other header. */
    .netdefense-group-header {
        background: transparent !important;
        border-bottom: 1px solid rgba(128, 128, 128, 0.35);
        padding-top: 18px !important;
        padding-bottom: 6px !important;
    }
    .netdefense-group-header span {
        text-transform: uppercase;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.08em;
        opacity: 0.75;
    }
</style>

<script type="text/javascript">
    // State
    var apiConfigured = false;

    // Generate UUID v4 function
    function generateUUID() {
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
            var r = Math.random() * 16 | 0, v = c == 'x' ? r : (r & 0x3 | 0x8);
            return v.toString(16);
        });
    }

    // Update enable section based on API status
    function updateEnableSection() {
        var enableSection = $('#enableSection');
        var enableCheckbox = $('#settings\\.enabled');
        var enableWarning = $('#enableWarning');

        if (apiConfigured) {
            enableSection.removeClass('disabled');
            enableCheckbox.prop('disabled', false);
            enableWarning.hide();
        } else {
            enableSection.addClass('disabled');
            enableCheckbox.prop('disabled', true).prop('checked', false);
            enableWarning.show();
        }
    }

    // Check API status
    function checkApiStatus() {
        $.ajax({
            url: '/api/netdefense/settings/getApiStatus',
            type: 'GET',
            success: function(data) {
                apiConfigured = data.configured;
                updateApiStatusDisplay(data);
                updateEnableSection();
                updateStatusPanel(data);
            },
            error: function() {
                $('#apiStatusText').html('<i class="fa fa-exclamation-circle"></i> Error checking status').removeClass().addClass('text-danger');
                apiConfigured = false;
                updateEnableSection();
            }
        });
    }

    // Load available shells and current value for Pathfinder dropdown
    function loadPathfinderShells() {
        // Fetch both shells list and current settings
        $.when(
            $.ajax({ url: '/api/netdefense/settings/getShells', type: 'GET' }),
            $.ajax({ url: '/api/netdefense/settings/get', type: 'GET' })
        ).done(function(shellsResponse, settingsResponse) {
            var shells = shellsResponse[0];
            var settings = settingsResponse[0];

            var shellSelect = $('#pathfinderShellSelect');
            var shellHidden = $('#settings\\.pathfinderShell');
            shellSelect.empty();

            // Populate options
            $.each(shells, function(path, label) {
                shellSelect.append($('<option></option>').val(path).text(label));
            });

            // Set current value from settings
            var currentShell = '';
            if (settings && settings.settings && settings.settings.pathfinderShell) {
                currentShell = settings.settings.pathfinderShell;
            }
            if (currentShell) {
                shellSelect.val(currentShell);
                shellHidden.val(currentShell);
            }

            // Sync hidden input when select changes
            shellSelect.on('change', function() {
                shellHidden.val($(this).val());
            });

            shellSelect.selectpicker('refresh');
        }).fail(function(xhr, status, error) {
            console.error('Failed to load shells:', status, error);
        });
    }

    // Only the rows of the chosen TLS Mode are shown.
    function updateTLSModeRows() {
        var mode = $('#settings\\.tlsMode').val() || 'system';
        $('#tlsCaFileRow').toggle(mode === 'custom_ca');
        $('#tlsSpkiHashesRow').toggle(mode === 'spki_pinned');
        $('#extraCaFileRow').toggle(mode === 'system');
    }

    // The settings that once turned verification off, as they are saved. One
    // that is off is named, as the agent names it in its log and its task
    // results, and its row is shown so it can be turned back on.
    var ignoredVerifySettings = [
        ['sslVerify', 'SSL Verification', 'ssl_verify'],
        ['tofuSslVerify', 'TOFU Key Fetch SSL Verification', 'tofu_ssl_verify'],
        ['pathfinderTlsVerify', 'Pathfinder SSL Verification', 'pathfinder_tls_verify']
    ];

    // keepRow leaves the row shown while the operator ticks its boxes back on;
    // it hides once every box is on and the settings are applied or loaded.
    function updateIgnoredVerifyNotice(keepRow) {
        var off = [];
        $.each(ignoredVerifySettings, function(i, s) {
            if (!$('#settings\\.' + s[0]).is(':checked')) {
                off.push(s[1] + ' (' + s[2] + '=false)');
            }
        });
        var el = $('#statusIgnoredVerify');
        if (off.length === 0) {
            el.hide().empty();
            if (keepRow !== true) {
                $('#ignoredVerifyRow').hide();
            }
            return;
        }
        var names = off.length === 1 ? off[0] : off.slice(0, -1).join(', ') + ' and ' + off[off.length - 1];
        var mode = $('#settings\\.tlsMode').val() || 'system';
        el.text(names + (off.length === 1 ? ' is' : ' are') + ' off in these settings and no longer honoured: ' +
            'the connections to NetDefense are verified under TLS Mode ' + mode + '. ' +
            'For a NetDefense server with a private CA, set TLS Mode to Custom CA (Advanced Settings, Control Plane).').show();
        $('#ignoredVerifyRow').show();
    }

    // statusCell is an icon and a label. The label is always text, never
    // markup: it carries values from the agent's status file, and an error
    // can quote what a peer sent (a certificate's names).
    function statusCell(cls, icon, label) {
        return $('<span>').addClass(cls)
            .append($('<i>').addClass('fa ' + icon))
            .append(document.createTextNode(' ' + label));
    }

    // Fetch agent runtime status (version + WS connection) from
    // /var/run/ndagent.status via the ServiceController endpoint.
    function checkAgentStatus() {
        $.ajax({
            url: '/api/netdefense/service/agentStatus',
            type: 'GET',
            success: function(data) {
                var versionEl = $('#statusAgentVersion');
                var connEl = $('#statusServerConnection');
                var keyEl = $('#statusKeyMismatch');

                if (data.key_state === 'mismatch') {
                    keyEl.text('Device key mismatch - ' + (data.key_message || 'rebind required')).show();
                } else {
                    keyEl.hide().empty();
                }

                var tlsEl = $('#statusTLSError');
                if (data.tls_error && !data.stale) {
                    tlsEl.text('Every connection to NetDefense is refused: TLS Mode cannot be used - ' + data.tls_error +
                        '. Fix it in Advanced Settings, Control Plane, and apply.').show();
                } else {
                    tlsEl.hide().empty();
                }

                if (data.version && data.version !== 'unknown') {
                    versionEl.empty().append(statusCell('text-success', 'fa-check-circle', data.version));
                } else {
                    versionEl.empty().append(statusCell('text-warning', 'fa-question-circle', 'Unknown'));
                }

                var cell;
                if (data.connected) {
                    var label = 'Connected';
                    if (data.server) {
                        label += ' (' + data.server + ')';
                    }
                    cell = statusCell('text-success', 'fa-check-circle', label);
                } else if (data.stale && data.state !== 'unknown') {
                    cell = statusCell('text-warning', 'fa-exclamation-triangle', 'Stale (' + data.state + ')');
                } else if (data.state === 'connecting') {
                    cell = statusCell('text-warning', 'fa-spinner fa-spin', 'Connecting');
                } else if (data.state === 'pending') {
                    cell = statusCell('text-info', 'fa-hourglass-half', 'Waiting for approval in NetDefense');
                } else if (data.state === 'disabled') {
                    cell = statusCell('text-warning', 'fa-pause-circle', 'Disabled in NetDefense');
                } else if (data.state === 'disconnected') {
                    var label = 'Disconnected';
                    if (data.last_error) {
                        label += ' — ' + data.last_error;
                    }
                    cell = statusCell('text-danger', 'fa-times-circle', label);
                } else {
                    cell = statusCell('text-danger', 'fa-times-circle', 'Unknown');
                }
                connEl.empty().append(cell);
            },
            error: function() {
                $('#statusKeyMismatch').hide().empty();
                $('#statusTLSError').hide().empty();
                $('#statusAgentVersion').html('<span class="text-danger"><i class="fa fa-question-circle"></i> Unknown</span>');
                $('#statusServerConnection').html('<span class="text-danger"><i class="fa fa-question-circle"></i> Unknown</span>');
            }
        });
    }

    // Render the human-readable service status text. The buttons + pill are
    // rendered separately by upstream's updateServiceControlUI into
    // #service_status_container.
    function checkServiceStatus() {
        $.ajax({
            url: '/api/netdefense/service/status',
            type: 'GET',
            success: function(data) {
                var statusEl = $('#statusService');
                if (data.status === 'running') {
                    statusEl.html('<span class="text-success"><i class="fa fa-check-circle"></i> Running</span>');
                } else {
                    statusEl.html('<span class="text-warning"><i class="fa fa-stop-circle"></i> Stopped</span>');
                }
            },
            error: function() {
                $('#statusService').html('<span class="text-danger"><i class="fa fa-question-circle"></i> Unknown</span>');
            }
        });
    }

    function updateStatusPanel(data) {
        // Update status panel
        var apiStatus = $('#statusApiCreds');
        if (data.configured) {
            apiStatus.html('<i class="fa fa-check-circle"></i> Configured').removeClass().addClass('text-success');
        } else {
            apiStatus.html('<i class="fa fa-times-circle"></i> Not Configured').removeClass().addClass('text-danger');
        }
    }

    function updateApiStatusDisplay(data) {
        var statusText = $('#apiStatusText');
        var setupBtn = $('#setupApiCredsBtn');
        var regenBtn = $('#regenerateApiCredsBtn');
        var badge = $('#apiBadge');

        if (data.configured) {
            statusText.html('<i class="fa fa-check-circle"></i> API credentials are configured and ready.').removeClass().addClass('text-success');
            badge.text('Configured').removeClass('label-warning label-danger').addClass('label-success');
            setupBtn.hide();
            regenBtn.show();
        } else {
            statusText.html('<i class="fa fa-exclamation-triangle"></i> API credentials not configured.').removeClass().addClass('text-warning');
            badge.text('Required').removeClass('label-success label-danger').addClass('label-warning');
            setupBtn.show();
            regenBtn.hide();
        }
    }

    $(document).ready(function() {
        // Load form data (pathfinderShell is handled separately)
        mapDataToFormUI({'frmSettings':"/api/netdefense/settings/get"}).done(function(data) {
            $('.selectpicker').selectpicker('refresh');
            updateTLSModeRows();
            updateIgnoredVerifyNotice();

            // Auto-generate Device ID UUID if field is empty
            var deviceIdField = $('#settings\\.deviceId');
            if (deviceIdField.length > 0 && (!deviceIdField.val() || deviceIdField.val().trim() === '')) {
                var newUUID = generateUUID();
                deviceIdField.val(newUUID);
            }
        });

        $('#settings\\.tlsMode').on('change', function() {
            updateTLSModeRows();
            updateIgnoredVerifyNotice(true);
        });
        $('#settings\\.sslVerify, #settings\\.tofuSslVerify, #settings\\.pathfinderTlsVerify').on('change', function() {
            updateIgnoredVerifyNotice(true);
        });

        // Load shells dropdown separately (not part of standard form binding)
        loadPathfinderShells();

        // Check API status and service status on page load
        checkApiStatus();
        checkServiceStatus();
        checkAgentStatus();

        // Initialize standard OPNsense service control buttons (Start/Stop/Restart)
        updateServiceControlUI('netdefense');

        // Setup API Credentials button handler
        $('#setupApiCredsBtn').click(function() {
            var btn = $(this);
            btn.prop('disabled', true).html('<i class="fa fa-spinner fa-spin"></i> Setting up...');

            $.ajax({
                url: '/api/netdefense/settings/setupApiCreds',
                type: 'POST',
                success: function(data) {
                    if (data.result === 'ok') {
                        BootstrapDialog.show({
                            type: BootstrapDialog.TYPE_SUCCESS,
                            title: 'API Credentials Configured',
                            message: 'API credentials have been set up successfully. You can now enable the NetDefense agent.',
                            buttons: [{
                                label: 'OK',
                                cssClass: 'btn-success',
                                action: function(dialog) {
                                    dialog.close();
                                    checkApiStatus();
                                }
                            }]
                        });
                    } else {
                        BootstrapDialog.show({
                            type: BootstrapDialog.TYPE_DANGER,
                            title: 'Setup Failed',
                            message: data.message || 'Failed to set up API credentials.'
                        });
                    }
                    btn.prop('disabled', false).html('<i class="fa fa-key"></i> Setup API Credentials');
                },
                error: function() {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_DANGER,
                        title: 'Error',
                        message: 'An error occurred while setting up API credentials.'
                    });
                    btn.prop('disabled', false).html('<i class="fa fa-key"></i> Setup API Credentials');
                }
            });
        });

        // Regenerate API Credentials button handler
        $('#regenerateApiCredsBtn').click(function() {
            BootstrapDialog.confirm({
                title: 'Rotate API Credentials',
                message: '<p>This will:</p><ul><li>Delete <strong>all</strong> existing API keys for the netdefense-agent user</li><li>Generate new API credentials</li><li>Restart the NetDefense service</li></ul><p>Continue?</p>',
                type: BootstrapDialog.TYPE_WARNING,
                btnOKLabel: 'Rotate Credentials',
                btnOKClass: 'btn-warning',
                callback: function(result) {
                    if (result) {
                        var btn = $('#regenerateApiCredsBtn');
                        btn.prop('disabled', true).html('<i class="fa fa-spinner fa-spin"></i> Rotating...');

                        $.ajax({
                            url: '/api/netdefense/settings/regenerateApiCreds',
                            type: 'POST',
                            success: function(data) {
                                if (data.result === 'ok') {
                                    BootstrapDialog.show({
                                        type: BootstrapDialog.TYPE_SUCCESS,
                                        title: 'Credentials Rotated',
                                        message: 'API credentials have been rotated successfully. All old keys have been revoked.'
                                    });
                                    checkApiStatus();
                                } else {
                                    BootstrapDialog.show({
                                        type: BootstrapDialog.TYPE_DANGER,
                                        title: 'Rotation Failed',
                                        message: data.message || 'Failed to rotate API credentials.'
                                    });
                                }
                                btn.prop('disabled', false).html('<i class="fa fa-refresh"></i> Rotate Credentials');
                            },
                            error: function() {
                                BootstrapDialog.show({
                                    type: BootstrapDialog.TYPE_DANGER,
                                    title: 'Error',
                                    message: 'An error occurred.'
                                });
                                btn.prop('disabled', false).html('<i class="fa fa-refresh"></i> Rotate Credentials');
                            }
                        });
                    }
                }
            });
        });

        // Reset Device ID button handler
        $('#resetDeviceIdBtn').click(function() {
            var deviceIdField = $('#settings\\.deviceId');
            var newUUID = generateUUID();
            deviceIdField.val(newUUID);

            var btn = $(this);
            btn.html('<i class="fa fa-check"></i> Generated!').removeClass('btn-default').addClass('btn-success');
            setTimeout(function() {
                btn.html('<i class="fa fa-refresh"></i> Reset ID').removeClass('btn-success').addClass('btn-default');
            }, 2000);
        });

        // Apply button handler
        $("#applyBtn").click(function() {
            var btn = $(this);

            // Client-side validation
            var errors = [];
            var uuidPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

            var token = $('#settings\\.token').val().trim();
            var deviceId = $('#settings\\.deviceId').val().trim();

            if (!token) {
                errors.push('Registration Token is required');
                $('#settings\\.token').closest('tr').addClass('has-error');
            } else if (!uuidPattern.test(token)) {
                errors.push('Registration Token must be a valid UUID format');
                $('#settings\\.token').closest('tr').addClass('has-error');
            } else {
                $('#settings\\.token').closest('tr').removeClass('has-error');
            }

            if (!deviceId) {
                errors.push('Device ID is required');
                $('#settings\\.deviceId').closest('td').addClass('has-error');
            } else if (!uuidPattern.test(deviceId)) {
                errors.push('Device ID must be a valid UUID format');
                $('#settings\\.deviceId').closest('td').addClass('has-error');
            } else {
                $('#settings\\.deviceId').closest('td').removeClass('has-error');
            }

            var tlsMode = $('#settings\\.tlsMode').val();
            if (tlsMode === 'custom_ca' && !$('#settings\\.tlsCaFile').val().trim()) {
                errors.push('TLS Mode Custom CA needs a CA File');
                $('#tlsCaFileRow').addClass('has-error');
            } else {
                $('#tlsCaFileRow').removeClass('has-error');
            }
            if (tlsMode === 'spki_pinned' && !$('#settings\\.tlsSpkiHashes').val().trim()) {
                errors.push('TLS Mode SPKI pinned needs SPKI Hashes');
                $('#tlsSpkiHashesRow').addClass('has-error');
            } else {
                $('#tlsSpkiHashesRow').removeClass('has-error');
            }

            if (errors.length > 0) {
                BootstrapDialog.show({
                    type: BootstrapDialog.TYPE_WARNING,
                    title: 'Validation Error',
                    message: '<ul><li>' + errors.join('</li><li>') + '</li></ul>',
                    buttons: [{
                        label: 'OK',
                        cssClass: 'btn-warning',
                        action: function(dialog) { dialog.close(); }
                    }]
                });
                return;
            }

            btn.prop('disabled', true).html('<i class="fa fa-spinner fa-spin"></i> Applying...');

            saveFormToEndpoint("/api/netdefense/settings/set", 'frmSettings', function() {
                // Settings saved, now reconfigure
                $.ajax({
                    url: '/api/netdefense/service/reconfigure',
                    type: 'POST',
                    success: function(data) {
                        updateIgnoredVerifyNotice();
                        // Refresh status displays after applying
                        setTimeout(function() {
                            checkServiceStatus();
                            checkAgentStatus();
                            updateServiceControlUI('netdefense');
                        }, 1000);
                        btn.prop('disabled', false).html('<i class="fa fa-save"></i> Apply');
                        BootstrapDialog.show({
                            type: BootstrapDialog.TYPE_SUCCESS,
                            title: 'Settings Applied',
                            message: 'NetDefense settings have been saved and applied.',
                            buttons: [{
                                label: 'OK',
                                cssClass: 'btn-success',
                                action: function(dialog) { dialog.close(); }
                            }]
                        });
                    },
                    error: function() {
                        btn.prop('disabled', false).html('<i class="fa fa-save"></i> Apply');
                        BootstrapDialog.show({
                            type: BootstrapDialog.TYPE_DANGER,
                            title: 'Error',
                            message: 'Failed to apply settings.'
                        });
                    }
                });
            }, true, function() {
                btn.prop('disabled', false).html('<i class="fa fa-save"></i> Apply');
            });
        });
    });
</script>

<!-- Status Panel -->
<div class="content-box __mb">
    <table class="table table-striped">
        <thead>
            <tr>
                <th colspan="4"><i class="fa fa-shield"></i> {{ lang._('NetDefense Agent Status') }}</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td style="width: 22%;"><strong>{{ lang._('API Credentials') }}</strong></td>
                <td style="width: 28%;" id="statusApiCreds"><i class="fa fa-spinner fa-spin"></i> {{ lang._('Checking...') }}</td>
                <td style="width: 22%;"><strong>{{ lang._('Agent Version') }}</strong></td>
                <td style="width: 28%;" id="statusAgentVersion"><i class="fa fa-spinner fa-spin"></i> {{ lang._('Checking...') }}</td>
            </tr>
            <tr>
                <td><strong>{{ lang._('Service') }}</strong></td>
                <td>
                    <span id="statusService"><i class="fa fa-spinner fa-spin"></i> {{ lang._('Checking...') }}</span>
                    <span id="service_status_container"></span>
                </td>
                <td><strong>{{ lang._('Server Connection') }}</strong></td>
                <td id="statusServerConnection"><i class="fa fa-spinner fa-spin"></i> {{ lang._('Checking...') }}</td>
            </tr>
        </tbody>
    </table>
    <div id="statusKeyMismatch" class="alert alert-danger" style="display:none; margin: 10px;"></div>
    <div id="statusTLSError" class="alert alert-danger" style="display:none; margin: 10px;"></div>
    <div id="statusIgnoredVerify" class="alert alert-warning" style="display:none; margin: 10px;"></div>
</div>

<!-- Step 1: API Configuration -->
<div class="content-box __mb">
    <table class="table table-striped">
        <thead>
            <tr>
                <th><i class="fa fa-key"></i> {{ lang._('Step 1: API Configuration') }}</th>
                <th style="text-align: right;"><span id="apiBadge" class="label label-warning">{{ lang._('Required') }}</span></th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td colspan="2">
                    <p id="apiStatusText">
                        <i class="fa fa-spinner fa-spin"></i> {{ lang._('Checking API status...') }}
                    </p>
                    <div class="nd-btn-group">
                        <button type="button" class="btn btn-primary" id="setupApiCredsBtn" style="display:none;">
                            <i class="fa fa-key"></i> {{ lang._('Setup API Credentials') }}
                        </button>
                        <button type="button" class="btn btn-warning" id="regenerateApiCredsBtn" style="display:none;">
                            <i class="fa fa-refresh"></i> {{ lang._('Rotate Credentials') }}
                        </button>
                    </div>
                    <div class="alert alert-info" style="margin-top: 15px; margin-bottom: 0;">
                        <i class="fa fa-info-circle"></i>
                        {{ lang._('API credentials allow the NetDefense agent to manage the system. A user "netdefense-agent" with full administrative privileges is automatically created.') }}
                    </div>
                </td>
            </tr>
        </tbody>
    </table>
</div>

<!-- Step 2: Service Settings -->
<div class="content-box">
    <form id="frmSettings">
        <table class="table table-striped">
            <thead>
                <tr>
                    <th colspan="2"><i class="fa fa-cog"></i> {{ lang._('Step 2: Service Configuration') }}</th>
                </tr>
            </thead>
            <tbody>
                <!-- Enable Section -->
                <tr>
                    <td style="width: 22%;"><strong>{{ lang._('Enable Agent') }}</strong></td>
                    <td>
                        <div id="enableSection" class="nd-enable-section disabled">
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.enabled"> {{ lang._('Enable NetDefense Agent') }}
                            </label>
                            <div class="help-block">{{ lang._('Activates the NetDefense Agent service to connect to the central server.') }}</div>
                            <div id="enableWarning" class="alert alert-warning" style="display:none; margin-top: 10px; margin-bottom: 0;">
                                <i class="fa fa-exclamation-triangle"></i>
                                {{ lang._('You must configure API credentials before enabling the service.') }}
                            </div>
                        </div>
                    </td>
                </tr>
                <tr>
                    <td><strong>{{ lang._('Registration Token') }}</strong></td>
                    <td>
                        <input type="text" class="form-control" id="settings.token" name="settings.token" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx">
                        <div class="help-block">{{ lang._('Organization token for NetDefense registration.') }}</div>
                    </td>
                </tr>
                <tr>
                    <td><strong>{{ lang._('Device ID') }}</strong></td>
                    <td>
                        <table class="table table-condensed" style="margin-bottom: 0; background: transparent;">
                            <tr style="border: none;">
                                <td style="padding: 0; border: none;">
                                    <input type="text" class="form-control" id="settings.deviceId" name="settings.deviceId">
                                </td>
                                <td style="padding: 0 0 0 10px; width: 1%; border: none;">
                                    <button type="button" class="btn btn-default" id="resetDeviceIdBtn">
                                        <i class="fa fa-refresh"></i> {{ lang._('Reset ID') }}
                                    </button>
                                </td>
                            </tr>
                        </table>
                        <div class="help-block">{{ lang._('Unique identifier for this device (auto-generated if empty).') }}</div>
                    </td>
                </tr>
            </tbody>
        </table>

        <!-- Advanced Settings (Collapsible) -->
        <table class="table table-striped">
            <thead>
                <tr style="cursor: pointer;" data-toggle="collapse" data-target="#advancedSettings">
                    <th>
                        <i class="fa fa-sliders"></i> {{ lang._('Advanced Settings') }}
                        <i class="fa fa-chevron-down pull-right" id="advancedToggle"></i>
                    </th>
                </tr>
            </thead>
        </table>
        <div id="advancedSettings" class="collapse">
            <table class="table table-striped">
                <tbody>
                    <tr>
                        <td colspan="2" class="netdefense-group-header">
                            <span>{{ lang._('Control Plane') }}</span>
                        </td>
                    </tr>
                    <tr>
                        <td style="width: 22%;"><strong>{{ lang._('Server Address') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.serverAddress" name="settings.serverAddress" placeholder="https://hub.netdefense.io">
                            <div class="help-block">
                                {{ lang._('Where this device connects. Change only for a self-hosted deployment.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#server-address" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('TLS Mode') }}</strong></td>
                        <td>
                            <select class="form-control selectpicker" id="settings.tlsMode" name="settings.tlsMode">
                                <option value="system" selected>{{ lang._('System (built-in roots plus Extra CA File)') }}</option>
                                <option value="custom_ca">{{ lang._('Custom CA (only the CAs of CA File)') }}</option>
                                <option value="spki_pinned">{{ lang._('SPKI pinned (only the keys of SPKI Hashes)') }}</option>
                            </select>
                            <div class="help-block">
                                {{ lang._('What the connections to NetDefense, the relay of remote sessions included, verify the server against. System trusts the roots built into the agent, never the certificate store of the firewall. Choose Custom CA for a NetDefense server with a private CA. Trust material that cannot be used refuses every connection; nothing turns verification off.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#tls-mode" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr id="tlsCaFileRow">
                        <td><strong>{{ lang._('CA File') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.tlsCaFile" name="settings.tlsCaFile" placeholder="/usr/local/etc/ndagent-ca.pem">
                            <div class="help-block">
                                {{ lang._('PEM file of the CA that issued the certificate of the NetDefense server (or that self-signed certificate itself), trusted alone. It must hold the CA of the relay (Pathfinder Address) too. The file must be owned by root and writable by root alone, in a directory only root can write.') }}
                            </div>
                        </td>
                    </tr>
                    <tr id="tlsSpkiHashesRow">
                        <td><strong>{{ lang._('SPKI Hashes') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.tlsSpkiHashes" name="settings.tlsSpkiHashes" placeholder="sha256/(44 base64 characters), sha256/(the next key)">
                            <div class="help-block">
                                {{ lang._('The NetDefense server keys trusted, as sha256/ and base64, separated by commas or spaces (up to 16): the key of the server and the key of the relay (Pathfinder Address). Only the key of the server itself counts, so pin only a key you control: a certificate from a public CA usually comes with a new key at each renewal. Add the next key before a key changes.') }}
                            </div>
                        </td>
                    </tr>
                    <tr id="extraCaFileRow">
                        <td><strong>{{ lang._('Extra CA File') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.extraCaFile" name="settings.extraCaFile" placeholder="/usr/local/etc/ndagent-extra-ca.pem">
                            <div class="help-block">
                                {{ lang._('Optional. CA certificates of a TLS-inspection proxy, trusted for the connections to NetDefense besides the built-in roots. The file must be owned by root and writable by root alone, in a directory only root can write.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#extra-ca-file" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr id="ignoredVerifyRow" style="display:none;">
                        <td><strong>{{ lang._('SSL Verification') }}</strong></td>
                        <td>
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.sslVerify" name="settings.sslVerify" checked> {{ lang._('SSL Verification') }}
                            </label>
                            <br>
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.tofuSslVerify" name="settings.tofuSslVerify" checked> {{ lang._('TOFU Key Fetch SSL Verification') }}
                            </label>
                            <br>
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.pathfinderTlsVerify" name="settings.pathfinderTlsVerify" checked> {{ lang._('Pathfinder SSL Verification') }}
                            </label>
                            <div class="help-block">
                                {{ lang._('No longer honoured since agent 1.31.0: the connections to NetDefense are always verified, under TLS Mode. Turn these back on and apply to clear the notice; they are shown only while one is off.') }}
                            </div>
                        </td>
                    </tr>

                    <tr>
                        <td colspan="2" class="netdefense-group-header">
                            <span>{{ lang._('Remote Access') }}</span>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Pathfinder Address') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.pathfinderHost" name="settings.pathfinderHost" placeholder="https://pathfinder.netdefense.io">
                            <div class="help-block">
                                {{ lang._('Relay used for remote sessions. Change only for a self-hosted deployment.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#pathfinder-address" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Pathfinder Shell') }}</strong></td>
                        <td>
                            <select class="form-control selectpicker" id="pathfinderShellSelect">
                                <!-- Options populated dynamically via JavaScript -->
                            </select>
                            <input type="hidden" id="settings.pathfinderShell" name="settings.pathfinderShell" value="">
                            <div class="help-block">
                                {{ lang._('Shell launched for an interactive remote session.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#pathfinder-shell" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Remote Access Policy') }}</strong></td>
                        <td>
                            <select class="form-control selectpicker" id="settings.remoteAccessPolicy" name="settings.remoteAccessPolicy">
                                <option value="full" selected>{{ lang._('Full access (shell, SSH and web UI)') }}</option>
                                <option value="readonly">{{ lang._('Read-only web UI only (no shell)') }}</option>
                                <option value="disabled">{{ lang._('Disabled (refuse all remote sessions)') }}</option>
                            </select>
                            <div class="help-block">
                                {{ lang._('Ceiling on remote sessions for this device. Set here, and cannot be raised remotely.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#remote-access-policy" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>

                    <tr>
                        <td colspan="2" class="netdefense-group-header">
                            <span>{{ lang._('Configuration Sync') }}</span>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Allow All Snippet Content') }}</strong></td>
                        <td>
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.allowAllSnippetContent" name="settings.allowAllSnippetContent"> {{ lang._('Apply privileged snippet content instead of refusing it') }}
                            </label>
                            <div class="help-block">
                                {{ lang._('Off by default: broad privileges, system scope, interactive shells, SSH keys, Zabbix sudo, adding or changing authentication servers, the login order, and adding or updating certificates and CAs are refused.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#allow-all-snippet-content" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Refuse Custom Software Sources') }}</strong></td>
                        <td>
                            <label class="checkbox-inline">
                                <input type="checkbox" id="settings.refuseCustomSoftwareSources" name="settings.refuseCustomSoftwareSources"> {{ lang._('Refuse custom package repositories and external packages') }}
                            </label>
                            <div class="help-block">
                                {{ lang._('Off by default. When on, software policies may only install and remove packages from the OPNsense repositories.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#refuse-custom-software-sources" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>

                    <tr>
                        <td colspan="2" class="netdefense-group-header">
                            <span>{{ lang._('Maintenance') }}</span>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Log Level') }}</strong></td>
                        <td>
                            <select class="form-control selectpicker" id="settings.logLevel" name="settings.logLevel">
                                <option value="DEBUG">DEBUG</option>
                                <option value="INFO" selected>INFO</option>
                                <option value="WARNING">WARNING</option>
                                <option value="ERROR">ERROR</option>
                            </select>
                            <div class="help-block">
                                {{ lang._('Agent log verbosity.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#log-level" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>{{ lang._('Re-bind Token') }}</strong></td>
                        <td>
                            <input type="text" class="form-control" id="settings.bootstrapToken" name="settings.bootstrapToken" placeholder="" autocomplete="off">
                            <div class="help-block">
                                {{ lang._('One-time token to re-bind the signing key for this device. Clear it once the device shows ENABLED again.') }}
                                <a href="https://netdefense.io/docs/ndagent/configuration/#re-bind-token" target="_blank" rel="noopener">{{ lang._('Learn more') }}</a>
                            </div>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>

        <!-- Actions -->
        <table class="table">
            <tbody>
                <tr>
                    <td>
                        <button type="button" class="btn btn-primary" id="applyBtn">
                            <i class="fa fa-save"></i> {{ lang._('Apply') }}
                        </button>
                    </td>
                </tr>
            </tbody>
        </table>
    </form>
</div>

<script>
    // Toggle chevron for advanced settings
    $('#advancedSettings').on('show.bs.collapse', function () {
        $('#advancedToggle').removeClass('fa-chevron-down').addClass('fa-chevron-up');
    }).on('hide.bs.collapse', function () {
        $('#advancedToggle').removeClass('fa-chevron-up').addClass('fa-chevron-down');
    });
</script>
