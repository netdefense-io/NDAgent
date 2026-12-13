#!/usr/local/bin/php
<?php

/**
 * Copyright (C) 2026 NetDefense
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * Token-free entry point: idempotently reconcile the netdefense-readonly
 * OPNsense user + group to the desired state (READONLY_PRIVS), give the
 * netdefense-agent and netdefense-readonly users a scrambled password when
 * they have none, and grandfather any Settings field whose default changed
 * after a device's config.xml was last saved — on every package install or
 * upgrade.
 *
 * This script is invoked directly from the +MANIFEST post-install hook
 * after configd restarts and before run_migrations.php (whose save of a
 * node below the model's version would write the defaults first), so it
 * runs on every `pkg install` AND every `pkg upgrade` — not just on fresh
 * installs. That makes READONLY_PRIVS
 * the single source of truth for the read-only ACL: edit the constant,
 * ship a new package, and the updated priv set is reconciled on every
 * device at next upgrade without any manual intervention.
 *
 * The group is granted READONLY_PRIVS narrowed to the privileges the running
 * OPNsense knows, and that set moves with the system rather than with this
 * package. So it also runs at boot (the plugin's plugins.inc.d bootup hook)
 * and after a core update (rc.syshook.d/update), both with
 * --reload-on-change. Installing or removing another plugin at runtime
 * triggers nothing: run `configctl netdefense ensure-readonly` afterwards, or
 * press Setup.
 *
 * Does NOT require --token. Does NOT touch the agent token, device_uuid,
 * API key/secret, or any other Settings field beyond the two narrow
 * default-migrations below. Only calls ApiCredsProvisioner::ensurePassword()
 * and ReadOnlyUserProvisioner::provision() and fires the necessary backend
 * triggers.
 *
 * Passwords: earlier releases created both accounts with an empty one, which
 * makes OPNsense's own migration runner abort once any <user> lacks a uuid
 * attribute. An account with no password gets a random hash; one that already
 * has a password is never replaced. The agent account is never created or
 * deleted here. See LocalAccounts.
 *
 * Config-default migrations performed here. Both follow the same shape:
 * only touch config.xml when the plugin is already configured (token
 * present) AND the specific field's XML node is absent — i.e. this
 * device's saved config predates the field. A genuinely fresh,
 * never-configured device is left untouched here and picks up
 * Settings.xml's current <Default> the first time it IS configured (GUI
 * Apply or the unattended configure.php helper), so neither migration ever
 * fires for a real fresh install.
 *
 *   - webadminReadonlyUser: persists the read-only WebAdmin username
 *     default so the Volt template renders webadmin_readonly_user= in
 *     ndagent.conf on an upgrade from a version that predates the field.
 *   - rejectDangerousSnippets: persists an explicit "0" (off) so a device
 *     that was already relying on the old permissive default doesn't
 *     silently start rejecting dangerous SYNC_API snippet content it was
 *     already applying, now that Settings.xml's <Default> for this field
 *     is "1" (secure-by-default). This is the grandfathering mechanism for
 *     the reject_dangerous_snippets default flip (the Go-side default,
 *     this reconcile, and the rejection message format all need to stay
 *     in sync).
 *
 * Usage:
 *   ensure_readonly.php [--json] [--reload-on-change]
 *
 * --json adds privs_granted (how many privileges the group holds),
 * privs_left_out (the READONLY_PRIVS ids not granted) and privs_catalog_trusted
 * (false when the privilege catalog could not be read: the group then gains
 * nothing, and privs_left_out also lists ids the catalog may well know). With a
 * catalog the ids left out are also logged at NOTICE. --reload-on-change
 * reloads the template only when a Settings default was written, instead of on
 * every run.
 *
 * Exit codes:
 *   0   ok or skipped (no change needed), or a password could not be hashed
 *       — that is logged and reported as a warning but is never fatal, since
 *       the +MANIFEST hook runs this script without `|| true` and a
 *       password problem must not fail the pkg transaction
 *   1   failed
 */

require_once 'config.inc';
require_once 'auth.inc';
require_once 'script/load_phalcon.php';

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\NetDefense\ApiCredsProvisioner;
use OPNsense\NetDefense\ConfigTransaction;
use OPNsense\NetDefense\LocalAccounts;
use OPNsense\NetDefense\ReadOnlyUserProvisioner;
use OPNsense\NetDefense\Settings;

$json = in_array('--json', $argv ?? [], true);
$reloadOnChange = in_array('--reload-on-change', $argv ?? [], true);

function emit_ro(array $result, int $code, bool $asJson, array $notes = []): void
{
    if ($asJson) {
        echo json_encode($result, JSON_UNESCAPED_SLASHES) . "\n";
    } else {
        echo $result['message'] . "\n";
        foreach ($notes as $note) {
            echo $note . "\n";
        }
    }
    exit($code);
}

/**
 * Mirror a line to syslog: a bare `pkg upgrade` or the Firmware GUI do not
 * keep the post-install stdout anywhere persistent, and the account
 * passwords are otherwise changed silently.
 *
 * Opened once and never closed: on OPNsense 26.7 (syslog-ng 4.12) a closelog()
 * followed by another openlog() in the same process loses every line after
 * the first.
 */
function log_ro(int $priority, string $message): void
{
    static $opened = false;
    if (!$opened) {
        openlog('ndagent-ensure-readonly', LOG_PID, LOG_DAEMON);
        $opened = true;
    }
    syslog($priority, $message);
}

$roResult = null;
$agentPassword = ['result' => 'skipped', 'changed' => false, 'message' => ''];
$settingsChanged = false;

try {
    ConfigTransaction::begin();

    // Fill in an empty password on the agent's own account. Runs before the
    // read-only provisioner so each one builds its User model after the
    // previous one was serialized: the whole user set is rewritten from
    // whichever instance serializes last.
    $agentPassword = ApiCredsProvisioner::ensurePassword();

    // Reconcile user + group + priv set to desired state.
    $roResult = ReadOnlyUserProvisioner::provision();

    // Persist per-field defaults to config.xml when the plugin is
    // configured (token present) but a given field's XML node is absent.
    // We write the node directly rather than calling serializeToConfig(),
    // which would rewrite every Settings field.
    $cfg = Config::getInstance()->object();
    $isConfigured = isset($cfg->OPNsense->netdefense->settings)
        && (string)$cfg->OPNsense->netdefense->settings->token !== '';

    if (
        $isConfigured
        && !isset($cfg->OPNsense->netdefense->settings->webadminReadonlyUser)
    ) {
        $cfg->OPNsense->netdefense->settings->webadminReadonlyUser =
            ReadOnlyUserProvisioner::READONLY_USERNAME;
        $settingsChanged = true;
    }

    // Carry any existing rejectDangerousSnippets value across to its
    // positively-phrased replacement, allowAllSnippetContent, inverting it.
    //
    // This runs BEFORE the grandfathering block below and is the reason a
    // rename cannot change behaviour: a device that was explicitly permissive
    // (reject=0, typically because the grandfathering below wrote it on an
    // earlier upgrade) becomes allowAll=1 and stays permissive. A device that
    // was explicitly secure (reject=1) becomes allowAll=0 and stays secure.
    //
    // Without this, the new field would simply be absent on every existing
    // device, the model default (0 = secure) would apply, and the fleets
    // deliberately grandfathered as permissive would tighten silently on
    // package upgrade -- breaking in-use snippets with no warning.
    //
    // The old node is left in place rather than removed: it is inert once the
    // template stops reading it, and leaving it makes a downgrade to an
    // earlier plugin build behave correctly instead of reverting to defaults.
    // Any save of the Settings model drops it (a GUI Apply, or the migration
    // of a node below the model's version that the hook runs next).
    if (
        isset($cfg->OPNsense->netdefense->settings->rejectDangerousSnippets)
        && !isset($cfg->OPNsense->netdefense->settings->allowAllSnippetContent)
    ) {
        $wasRejecting = (string)$cfg->OPNsense->netdefense->settings->rejectDangerousSnippets === '1';
        $cfg->OPNsense->netdefense->settings->allowAllSnippetContent = $wasRejecting ? '0' : '1';
        $settingsChanged = true;
    }

    // Grandfather the previous permissive default (see the header docblock)
    // for any device already configured before either field existed in its
    // saved config.xml. Expressed in the new field: allow all = permissive.
    if (
        $isConfigured
        && !isset($cfg->OPNsense->netdefense->settings->allowAllSnippetContent)
    ) {
        $cfg->OPNsense->netdefense->settings->allowAllSnippetContent = '1';
        $settingsChanged = true;
    }

    $done = array_keys(array_filter([
        ReadOnlyUserProvisioner::READONLY_USERNAME . ' user and group reconciled' => $roResult['result'] === 'ok',
        ApiCredsProvisioner::NETDEFENSE_USERNAME . ' password set' => $agentPassword['changed'],
        'settings defaults written' => $settingsChanged,
    ]));
    if (!empty($done)) {
        ConfigTransaction::commit('NetDefense: ' . implode(', ', $done));
    } else {
        ConfigTransaction::end();
    }
} catch (\Exception $e) {
    ConfigTransaction::end();
    emit_ro(
        ['result' => 'failed', 'message' => 'Exception: ' . $e->getMessage()],
        1,
        $json
    );
}

// Backend triggers (outside the Config lock).
$backend = new Backend();

if ($roResult['result'] === 'ok') {
    $backend->configdpRun('auth sync group', [ReadOnlyUserProvisioner::READONLY_GROUPNAME]);
    $backend->configdpRun('auth sync user', [ReadOnlyUserProvisioner::READONLY_USERNAME]);
}

if ($agentPassword['changed']) {
    $backend->configdpRun('auth sync user', [ApiCredsProvisioner::NETDEFENSE_USERNAME]);
}

// Always reload the template so ndagent.conf reflects any state change —
// the read-only user was just created/repaired, or one of the
// webadminReadonlyUser / rejectDangerousSnippets defaults was just
// written to config.xml. With --reload-on-change (the boot and core-update
// runs) only a Settings default calls for it: rendering truncates and rewrites
// ndagent.conf and /etc/rc.conf.d/ndagent in place, which must not overlap the
// agent starting at boot.
if (!$reloadOnChange || $settingsChanged) {
    $backend->configdRun('template reload OPNsense/NetDefense');
}

$messages = [
    'ok'      => 'Read-only WebAdmin user provisioned.',
    'skipped' => 'Read-only WebAdmin user already up to date.',
    'failed'  => $roResult['message'] ?? 'Provisioning failed.',
];
$msg = isset($messages[$roResult['result']])
    ? $messages[$roResult['result']]
    : $roResult['message'] ?? 'Unknown result.';

$notes = [];
$warnings = [];
if ($agentPassword['result'] === 'ok') {
    $notes[] = $agentPassword['message'];
} elseif ($agentPassword['result'] === 'failed') {
    $warnings[] = $agentPassword['message'];
}
$roPassword = $roResult['password'] ?? LocalAccounts::PASSWORD_KEPT;
if ($roPassword === LocalAccounts::PASSWORD_SET) {
    $notes[] = 'Scrambled password set on the ' . ReadOnlyUserProvisioner::READONLY_USERNAME . ' user';
} elseif ($roPassword === LocalAccounts::PASSWORD_FAILED) {
    $warnings[] = 'Failed to generate a password hash for the ' . ReadOnlyUserProvisioner::READONLY_USERNAME . ' user';
}
$privs = $roResult['privs'] ?? null;
if ($privs !== null && !$privs['catalog_trusted']) {
    $warnings[] = 'The OPNsense privilege catalog could not be read; the ' . ReadOnlyUserProvisioner::READONLY_GROUPNAME
        . ' group keeps the privileges it already holds and gains none';
} elseif ($privs !== null && !empty($privs['left_out'])) {
    $notes[] = 'Left out of the read-only group, not defined by this OPNsense release or its installed plugins (' . count($privs['left_out']) . '): '
        . implode(', ', $privs['left_out']);
}
foreach ($notes as $note) {
    log_ro(LOG_NOTICE, $note);
}
foreach ($warnings as $warning) {
    log_ro(LOG_WARNING, $warning);
    $notes[] = 'WARNING: ' . $warning . '. Retry with: configctl netdefense ensure-readonly';
}

$payload = [
    'result' => $roResult['result'],
    'message' => $msg,
    'agent_password' => $agentPassword['result'],
];
if ($privs !== null) {
    $payload['privs_granted'] = $privs['granted'];
    $payload['privs_left_out'] = $privs['left_out'];
    $payload['privs_catalog_trusted'] = $privs['catalog_trusted'];
}
if (!empty($warnings)) {
    $payload['warnings'] = $warnings;
}

// A provisioner that failed only because it could not hash a password is a
// warning, not a failure: see the exit codes above.
$roFailed = $roResult['result'] === 'failed' && $roPassword !== LocalAccounts::PASSWORD_FAILED;

emit_ro($payload, $roFailed ? 1 : 0, $json, $notes);
