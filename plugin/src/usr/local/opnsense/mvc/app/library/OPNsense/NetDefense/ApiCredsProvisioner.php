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

namespace OPNsense\NetDefense;

use OPNsense\Core\Config;
use OPNsense\Auth\User;

/**
 * Shared OPNsense API credential provisioning for NetDefense.
 *
 * Used by both the web UI controller (Api\SettingsController) and the
 * unattended-install CLI helper (scripts/OPNsense/NetDefense/configure.php).
 *
 * The caller owns the config transaction (ConfigTransaction) and the Backend
 * triggers (configdpRun 'auth sync user' and configdRun 'template reload
 * OPNsense/NetDefense').
 * That separation lets the CLI persist token + deviceId + API creds in a
 * single Config save, while the web controller keeps its own transaction.
 */
class ApiCredsProvisioner
{
    /** Username for the auto-created OPNsense user that owns the API key. */
    const NETDEFENSE_USERNAME = 'netdefense-agent';

    /**
     * Report current state of the netdefense-agent user + API key.
     *
     * @return array{configured:bool,user_exists:bool,has_api_key:bool,key_count:int,message:string}
     */
    public static function status(): array
    {
        $status = [
            'configured' => false,
            'user_exists' => false,
            'has_api_key' => false,
            'key_count' => 0,
            'message' => '',
        ];

        $userMdl = new User();
        foreach ($userMdl->user->iterateItems() as $user) {
            if ((string)$user->name === self::NETDEFENSE_USERNAME) {
                $status['user_exists'] = true;
                $keys = $user->apikeys->all();
                if (!empty($keys)) {
                    $status['has_api_key'] = true;
                    $status['key_count'] = count($keys);
                }
                break;
            }
        }

        $config = Config::getInstance()->object();
        $apiConfigured = '0';
        $apiKey = '';
        if (isset($config->OPNsense->netdefense->settings)) {
            $apiConfigured = (string)$config->OPNsense->netdefense->settings->apiConfigured;
            $apiKey = (string)$config->OPNsense->netdefense->settings->apiKey;
        }

        $status['configured'] = ($apiConfigured === '1' && !empty($apiKey));
        $status['message'] = $status['configured']
            ? 'API credentials are configured and ready.'
            : 'API credentials not configured.';

        return $status;
    }

    /**
     * Provision (or rotate) the netdefense-agent user + API key.
     *
     * Caller is responsible for the config transaction (ConfigTransaction)
     * and the Backend triggers. This method only mutates the in-memory
     * Config tree and the User model.
     *
     * Idempotency: when $rotateExisting=false and the user already has at
     * least one API key, returns ['result'=>'skipped',...] without touching
     * the user model. When $rotateExisting=true, deletes all existing keys
     * for the user before generating a new one.
     *
     * A user created here gets a scrambled password (LocalAccounts). An
     * existing user's password is not looked at (the idempotent early
     * return skips it), so ensurePassword() is the separate, explicit repair.
     *
     * Failure compensation: if a fresh user is created here but key
     * generation fails, the just-added user is removed before returning so
     * a retry starts clean.
     *
     * The generated key + secret are written directly into the config XML
     * (so the Volt template renders them into ndagent.conf) but are never
     * returned to the caller — the operator should not see, log, or
     * screenshot the credential. Only the locally running agent needs it.
     *
     * @param bool $rotateExisting force key rotation (delete existing keys)
     * @return array{result:string,message:string}
     */
    public static function provision(bool $rotateExisting = false): array
    {
        $userMdl = new User();
        $existingUser = null;
        $existingUserUuid = null;
        $createdFreshUser = false;

        foreach ($userMdl->user->iterateItems() as $uuid => $user) {
            if ((string)$user->name === self::NETDEFENSE_USERNAME) {
                $existingUser = $user;
                $existingUserUuid = $uuid;
                break;
            }
        }

        // Idempotent skip: same op as setup, user+key already present.
        if (!$rotateExisting && $existingUser !== null) {
            $existingKeys = $existingUser->apikeys->all();
            if (!empty($existingKeys)) {
                $config = Config::getInstance()->object();
                $apiConfigured = isset($config->OPNsense->netdefense->settings)
                    ? (string)$config->OPNsense->netdefense->settings->apiConfigured
                    : '0';
                if ($apiConfigured === '1') {
                    return [
                        'result' => 'skipped',
                        'message' => 'API credentials already configured; no change.',
                    ];
                }
                // User has key but config XML lost track — fall through to
                // re-attach the existing key info to settings via a fresh add.
            }
        }

        // Create user if it doesn't exist.
        if ($existingUser === null) {
            $existingUser = $userMdl->user->Add();
            if ($existingUser === null) {
                return ['result' => 'failed', 'message' => 'Failed to create user'];
            }
            $existingUser->name = self::NETDEFENSE_USERNAME;
            $existingUser->disabled = '0';
            $existingUser->scope = 'user';
            $existingUser->descr = 'NetDefense Agent API User (auto-generated)';
            // Full admin privileges (page-all), matching the existing controller behavior.
            $existingUser->priv = 'page-all';
            // OPNsense refuses a user without a password; see LocalAccounts.
            if (LocalAccounts::fillPassword($userMdl, $existingUser) === LocalAccounts::PASSWORD_FAILED) {
                return [
                    'result' => 'failed',
                    'message' => 'Failed to generate a password hash for the ' . self::NETDEFENSE_USERNAME . ' user',
                ];
            }
            $createdFreshUser = true;
        }

        // For rotation, delete every existing key first so the saved set
        // contains only the freshly generated one.
        if ($rotateExisting) {
            $existingKeys = $existingUser->apikeys->all();
            foreach ($existingKeys as $keyData) {
                if (is_array($keyData) && isset($keyData['key'])) {
                    $existingUser->apikeys->del($keyData['key']);
                } elseif (is_string($keyData)) {
                    $existingUser->apikeys->del($keyData);
                }
            }
        }

        $keyResult = $existingUser->apikeys->add();
        if (empty($keyResult) || !isset($keyResult['key']) || !isset($keyResult['secret'])) {
            // If we just created this user, undo that so the next attempt is clean.
            if ($createdFreshUser && $existingUserUuid === null) {
                // Locate the freshly-added user by name and remove it.
                foreach ($userMdl->user->iterateItems() as $uuid => $user) {
                    if ((string)$user->name === self::NETDEFENSE_USERNAME) {
                        $userMdl->user->del($uuid);
                        break;
                    }
                }
            }
            return ['result' => 'failed', 'message' => 'Failed to generate API key'];
        }

        $userMdl->serializeToConfig(false, true);

        // Write apiKey/apiSecret/apiConfigured directly into the config XML
        // rather than going through the Settings model. The model requires
        // token + deviceId once the agent is enabled, but the
        // unattended-install path may set those in the same transaction (or
        // they may be empty for a standalone web-UI "Setup API" click). Direct XML write bypasses
        // that validation; the model's Apply path validates on the next
        // user-driven save.
        $config = Config::getInstance()->object();
        if (!isset($config->OPNsense)) {
            $config->addChild('OPNsense');
        }
        if (!isset($config->OPNsense->netdefense)) {
            $config->OPNsense->addChild('netdefense');
        }
        if (!isset($config->OPNsense->netdefense->settings)) {
            $config->OPNsense->netdefense->addChild('settings');
        }
        $settings = $config->OPNsense->netdefense->settings;
        $settings->apiKey = $keyResult['key'];
        $settings->apiSecret = $keyResult['secret'];
        $settings->apiConfigured = '1';

        return [
            'result' => 'ok',
            'message' => 'API credentials configured successfully',
        ];
    }

    /**
     * Give the existing netdefense-agent user a scrambled password when it
     * has none. Never creates the user, never touches its API keys or the
     * plugin settings, never replaces a password that is already set.
     *
     * Needed next to provision() because releases before this one created
     * the user with no password, and provision() returns 'skipped' before
     * it looks at the user once the credentials are in place. Call it before
     * provision(): that call builds its own User model, which must see this
     * one's result (see LocalAccounts::fillExistingPassword()).
     *
     * Caller owns the Config lock + save + Backend triggers, exactly as for
     * provision(), and saves when 'changed' is true.
     *
     * @return array{result:string,changed:bool,message:string} result is
     *         'ok' (password written), 'skipped' (user absent or already
     *         has a password) or 'failed' (no hash could be generated)
     */
    public static function ensurePassword(): array
    {
        $outcome = LocalAccounts::fillExistingPassword(self::NETDEFENSE_USERNAME);

        if ($outcome['failed']) {
            return [
                'result' => 'failed',
                'changed' => $outcome['changed'],
                'message' => 'Failed to generate a password hash for the ' . self::NETDEFENSE_USERNAME . ' user',
            ];
        }
        if ($outcome['changed']) {
            return [
                'result' => 'ok',
                'changed' => true,
                'message' => 'Scrambled password set on the ' . self::NETDEFENSE_USERNAME . ' user',
            ];
        }
        return [
            'result' => 'skipped',
            'changed' => false,
            'message' => $outcome['found']
                ? 'The ' . self::NETDEFENSE_USERNAME . ' user already has a password; no change.'
                : 'The ' . self::NETDEFENSE_USERNAME . ' user does not exist; nothing to repair.',
        ];
    }

    /**
     * The exact inverse of provision(): remove the netdefense-agent user,
     * its API key(s), and any group membership it still holds, then clear
     * apiKey/apiSecret/apiConfigured from the plugin settings.
     *
     * Called by the agent's self-decommission sequence through
     * `configure.php --deprovision-accounts`, and again by the uninstall
     * helper just before `pkg delete`.
     *
     * This MUST run locally, as root, and NOT over the OPNsense API: the
     * agent authenticates as netdefense-agent, and Usermanager refuses to
     * delete the account behind the request it is serving
     * ("Not allowed to remove logged in user netdefense-agent", HTTP 500).
     * That refusal is deterministic, so before this method existed every
     * decommissioned box kept a page-all user with a live API key in
     * config.xml.
     *
     * Caller owns the Config lock + save + Backend triggers, exactly as
     * for provision(). Idempotent: an already-absent user reports
     * 'skipped'.
     *
     * @return array{result:string,removed:bool,message:string}
     */
    public static function deprovision(): array
    {
        $removed = LocalAccounts::removeUser(self::NETDEFENSE_USERNAME);

        // The credentials in the settings tree belong to the user that was
        // just deleted; leaving them would only leave dead secrets behind.
        $config = Config::getInstance()->object();
        if (isset($config->OPNsense->netdefense->settings)) {
            $settings = $config->OPNsense->netdefense->settings;
            foreach (['apiKey', 'apiSecret'] as $field) {
                if ((string)$settings->$field !== '') {
                    $settings->$field = '';
                    $removed = true;
                }
            }
            if ((string)$settings->apiConfigured !== '0') {
                $settings->apiConfigured = '0';
                $removed = true;
            }
        }

        return [
            'result' => $removed ? 'ok' : 'skipped',
            'removed' => $removed,
            'message' => $removed
                ? 'API user and credentials removed.'
                : 'No API user or credentials present; no change.',
        ];
    }
}
