package tasks

import (
	"context"
	"errors"
	"fmt"

	"github.com/netdefense-io/ndagent/internal/logging"
	"github.com/netdefense-io/ndagent/internal/network"
	"github.com/netdefense-io/ndagent/internal/opnapi"
)

// HandlePullAPI handles the PULL task using OPNsense REST API.
// Uses API calls to fetch aliases by name or rules by description (partial match).
func HandlePullAPI(ctx context.Context, ws *network.WebSocketClient, cmd network.Command) error {
	log := logging.Named("PULL")

	log.Infow("Received PULL command", "task_id", cmd.TaskID)

	// Validate API client is configured
	apiClient := ws.GetAPIClient()
	if apiClient == nil {
		result := NewFailureResult("PULL not available: API credentials not configured")
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	// Parse payload
	if cmd.Payload == nil {
		result := NewFailureResult("No payload provided")
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	configType, _ := cmd.Payload["config_type"].(string)
	name, _ := cmd.Payload["name"].(string)

	if configType == "" || name == "" {
		result := NewFailureResult("Missing required payload fields: config_type and name")
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	log.Infow("Executing PULL",
		"config_type", configType,
		"name", name,
	)

	// Fetch by config type
	content, adminEquivalent, err := pullConfig(ctx, apiClient, configType, name)
	if errors.Is(err, errUnsupportedConfigType) {
		result := NewFailureResult(fmt.Sprintf("Unsupported config_type: %s", configType))
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	if err != nil {
		log.Errorw("Failed to pull config",
			"config_type", configType,
			"name", name,
			"error", err,
		)
		result := NewFailureResult(fmt.Sprintf("Failed to pull %s: %v", configType, err))
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	if content == nil {
		log.Infow("Config not found",
			"config_type", configType,
			"name", name,
		)
		result := NewFailureResult(fmt.Sprintf("%s '%s' not found", configType, name))
		return SendTaskResponse(ws, cmd.TaskID, result)
	}

	log.Infow("PULL successful",
		"config_type", configType,
		"name", name,
	)

	// Return success with content
	result := NewSuccessResultWithData(fmt.Sprintf("Found %s '%s'", configType, name), pullResultData(content, adminEquivalent))
	return SendTaskResponse(ws, cmd.TaskID, result)
}

var errUnsupportedConfigType = errors.New("unsupported config_type")

// pullConfig fetches the object a PULL names.
//
// adminEquivalent is set only for a user or a group that was found: the device's
// verdict, from its live rows, on whether the account or group is
// administrator-equivalent. It is a verdict about the device, not content, so it
// travels beside the content and never inside it, and NDBroker reads it from the
// signed response. An absent verdict means "not vouched for": an agent that
// predates it sends none.
func pullConfig(ctx context.Context, client *opnapi.Client, configType, name string) (content map[string]interface{}, adminEquivalent *bool, err error) {
	switch configType {
	case "alias":
		content, err = pullAlias(ctx, client, name)
	case "rule":
		content, err = pullRule(ctx, client, name)
	case "user":
		var verdict bool
		content, verdict, err = pullUser(ctx, client, name)
		if err == nil && content != nil {
			adminEquivalent = &verdict
		}
	case "group":
		var verdict bool
		content, verdict, err = pullGroup(ctx, client, name)
		if err == nil && content != nil {
			adminEquivalent = &verdict
		}
	case "unbound_host_override":
		content, err = pullHostOverride(ctx, client, name)
	case "unbound_domain_forward":
		content, err = pullDomainForward(ctx, client, name)
	case "unbound_host_alias":
		content, err = pullHostAlias(ctx, client, name)
	case "unbound_acl":
		content, err = pullUnboundACL(ctx, client, name)
	case "zabbix_settings":
		// Singleton — the `name` parameter is used as the destination
		// snippet name only; the agent always returns the full
		// zabbixagent settings tree.
		content, err = pullZabbixSettings(ctx, client)
	case "crowdsec_settings":
		content, err = pullCrowdsecSettings(ctx, client)
	case "zabbix_userparameter":
		content, err = pullZabbixUserParameter(ctx, client, name)
	case "zabbix_alias":
		content, err = pullZabbixAlias(ctx, client, name)
	case "cron":
		content, err = pullCron(ctx, client, name)
	default:
		return nil, nil, errUnsupportedConfigType
	}
	return content, adminEquivalent, err
}

// pullResultData is the data a successful PULL hands to the task response.
func pullResultData(content map[string]interface{}, adminEquivalent *bool) map[string]interface{} {
	data := map[string]interface{}{
		"content": content,
	}
	if adminEquivalent != nil {
		data["admin_equivalent"] = *adminEquivalent
	}
	return data
}

// pullUser searches for a user by exact name match and returns the portable
// format, without the password, and whether the live rows make the account
// administrator-equivalent.
func pullUser(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, bool, error) {
	// Find user by name
	rawUser, err := client.GetUserByName(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if rawUser == nil {
		return nil, false, nil // Not found
	}

	// Get all groups for name resolution, and for the verdict: an account is
	// administrator-equivalent through the groups it belongs to as much as
	// through its own privileges.
	groups, err := client.ListAllGroups(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("failed to list groups for resolution: %w", err)
	}

	// Convert to portable format
	payload := opnapi.ConvertUserToAPI(rawUser, groups)

	_, reasons := opnapi.BuildAccessIndex([]map[string]interface{}{rawUser}, groups, adminPrivPolicy(ctx, client), livePrivCatalog(ctx, client)).ElevatedUser(payload.Name)

	// Return as map for consistent API response
	return map[string]interface{}{
		"name":           payload.Name,
		"disabled":       payload.Disabled,
		"scope":          payload.Scope,
		"descr":          payload.Descr,
		"groups":         payload.Groups,
		"priv":           payload.Priv,
		"shell":          payload.Shell,
		"authorizedkeys": payload.AuthorizedKeys,
		"expires":        payload.Expires,
		"email":          payload.Email,
		"comment":        payload.Comment,
		"language":       payload.Language,
		"landing_page":   payload.LandingPage,
	}, len(reasons) > 0, nil
}

// pullGroup searches for a group by exact name match and returns the portable
// format and whether the group is administrator-equivalent.
func pullGroup(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, bool, error) {
	// Find group by name
	rawGroup, err := client.GetGroupByName(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if rawGroup == nil {
		return nil, false, nil // Not found
	}

	// Get all users for member name resolution
	users, err := client.ListAllUsers(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("failed to list users for resolution: %w", err)
	}

	// Convert to portable format
	payload := opnapi.ConvertGroupToAPI(rawGroup, users)

	_, reasons := opnapi.BuildAccessIndex(nil, []map[string]interface{}{rawGroup}, adminPrivPolicy(ctx, client), livePrivCatalog(ctx, client)).ElevatedGroup(payload.Name)

	// Return as map for consistent API response
	return map[string]interface{}{
		"name":            payload.Name,
		"description":     payload.Description,
		"priv":            payload.Priv,
		"members":         payload.Members,
		"source_networks": payload.SourceNetworks,
	}, len(reasons) > 0, nil
}

// pullHostOverride searches for a host override by hostname.domain and returns portable format.
func pullHostOverride(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, error) {
	// Parse hostname.domain format
	hostname, domain := parseHostDomainName(name)

	rawOverride, err := client.GetHostOverrideByName(ctx, hostname, domain)
	if err != nil {
		return nil, err
	}
	if rawOverride == nil {
		return nil, nil // Not found
	}

	// Convert to portable format
	payload := opnapi.ConvertHostOverrideToAPI(rawOverride)

	return map[string]interface{}{
		"uuid":        payload.UUID,
		"enabled":     payload.Enabled,
		"hostname":    payload.Hostname,
		"domain":      payload.Domain,
		"rr":          payload.RR,
		"server":      payload.Server,
		"mxprio":      payload.MXPrio,
		"mx":          payload.MX,
		"ttl":         payload.TTL,
		"txtdata":     payload.TXTData,
		"addptr":      payload.AddPTR,
		"description": payload.Description,
	}, nil
}

// pullDomainForward searches for a domain forward by domain name.
func pullDomainForward(ctx context.Context, client *opnapi.Client, domain string) (map[string]interface{}, error) {
	rawForward, err := client.GetForwardByDomain(ctx, domain)
	if err != nil {
		return nil, err
	}
	if rawForward == nil {
		return nil, nil // Not found
	}

	// Convert to portable format
	payload := opnapi.ConvertDomainForwardToAPI(rawForward)

	return map[string]interface{}{
		"uuid":                 payload.UUID,
		"enabled":              payload.Enabled,
		"type":                 payload.Type,
		"domain":               payload.Domain,
		"server":               payload.Server,
		"port":                 payload.Port,
		"verify":               payload.Verify,
		"forward_tcp_upstream": payload.ForwardTCPUpstream,
		"forward_first":        payload.ForwardFirst,
		"description":          payload.Description,
	}, nil
}

// pullHostAlias searches for a host alias by hostname.domain and returns portable format.
func pullHostAlias(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, error) {
	// Parse hostname.domain format
	hostname, domain := parseHostDomainName(name)

	rawAlias, err := client.GetHostAliasByName(ctx, hostname, domain)
	if err != nil {
		return nil, err
	}
	if rawAlias == nil {
		return nil, nil // Not found
	}

	// Get all host overrides for parent resolution
	hostOverrides, err := client.ListAllHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list host overrides for parent resolution: %w", err)
	}

	// Convert to portable format (resolves parent UUID to hostname+domain)
	payload := opnapi.ConvertHostAliasToAPI(rawAlias, hostOverrides)

	return map[string]interface{}{
		"uuid":            payload.UUID,
		"enabled":         payload.Enabled,
		"parent_hostname": payload.ParentHostname,
		"parent_domain":   payload.ParentDomain,
		"hostname":        payload.Hostname,
		"domain":          payload.Domain,
		"description":     payload.Description,
	}, nil
}

// pullUnboundACL searches for an Unbound ACL by name.
func pullUnboundACL(ctx context.Context, client *opnapi.Client, name string) (map[string]interface{}, error) {
	rawACL, err := client.GetACLByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if rawACL == nil {
		return nil, nil // Not found
	}

	// Convert to portable format
	payload := opnapi.ConvertACLToAPI(rawACL)

	return map[string]interface{}{
		"uuid":        payload.UUID,
		"enabled":     payload.Enabled,
		"name":        payload.Name,
		"action":      payload.Action,
		"networks":    payload.Networks,
		"description": payload.Description,
	}, nil
}

// errCrowdsecNotInstalled is a PULL of crowdsec_settings on a device without
// os-crowdsec, worded as the SYNC's skipped item is: "not found" read as a
// missing snippet.
var errCrowdsecNotInstalled = errors.New("os-crowdsec is not installed on this device (install it, for example with a software policy)")

// pullCrowdsecSettings returns the eight settings a CROWDSEC_SETTINGS snippet
// carries, booleans as real bools. A device without os-crowdsec has nothing to
// pull and fails with errCrowdsecNotInstalled.
func pullCrowdsecSettings(ctx context.Context, client *opnapi.Client) (map[string]interface{}, error) {
	current, err := client.GetCrowdsecGeneral(ctx)
	if err != nil {
		if opnapi.IsNotFound(err) {
			return nil, errCrowdsecNotInstalled
		}
		return nil, err
	}
	out := map[string]interface{}{}
	for _, key := range crowdsecKeys {
		value, ok := current[key]
		if !ok {
			continue
		}
		if crowdsecBoolKeys[key] {
			out[key] = normalizeCrowdsecValue(key, value) == "1"
		} else {
			out[key] = value
		}
	}
	return out, nil
}

// pullZabbixSettings fetches the full zabbixagent settings tree and flattens
// the OPNsense GET response shape (SelectMultiple dicts, val_N enum keys)
// into the portable APIZabbixSettingsPayload form sync_zabbix.go expects on
// the way back. The result is a single snippet that, on re-sync, replaces
// the device's settings wholesale.
//
// `name` is ignored on the agent side — Zabbix settings is a singleton, so
// there's nothing to look up. The broker uses the `name` argument as the
// destination snippet name.
func pullZabbixSettings(ctx context.Context, client *opnapi.Client) (map[string]interface{}, error) {
	raw, err := client.GetZabbixSettings(ctx)
	if err != nil {
		return nil, err
	}
	zaRaw, ok := raw["zabbixagent"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("settings response missing 'zabbixagent' wrapper")
	}

	local, _ := zaRaw["local"].(map[string]interface{})
	hostname, _ := local["hostname"].(string)

	settings, _ := zaRaw["settings"].(map[string]interface{})
	main, _ := settings["main"].(map[string]interface{})
	tuning, _ := settings["tuning"].(map[string]interface{})
	features, _ := settings["features"].(map[string]interface{})

	getStr := func(m map[string]interface{}, k string) string {
		v, _ := m[k].(string)
		return v
	}
	csvToList := func(s string) []string {
		if s == "" {
			return nil
		}
		// opnapi.ZabbixMultiSelectToCSV returns a comma-separated form;
		// split back into a list for the portable payload.
		var out []string
		start := 0
		for i := 0; i < len(s); i++ {
			if s[i] == ',' {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
		out = append(out, s[start:])
		return out
	}

	enabledBool := getStr(main, "enabled") == "1"

	return map[string]interface{}{
		"hostname":               hostname,
		"enabled":                enabledBool,
		"server_list":            csvToList(opnapi.ZabbixMultiSelectToCSV(main["serverList"])),
		"listen_port":            getStr(main, "listenPort"),
		"listen_ip":              csvToList(opnapi.ZabbixMultiSelectToCSV(main["listenIP"])),
		"source_ip":              getStr(main, "sourceIP"),
		"listen_backlog":         getStr(main, "listenBacklog"),
		"syslog_enable":          getStr(main, "syslogEnable") == "1",
		"log_file_size":          getStr(main, "logFileSize"),
		"debug_level":            opnapi.ZabbixDebugLevelFromGet(main["debugLevel"]),
		"sudo_root":              getStr(main, "sudoRoot") == "1",
		"start_agents":           getStr(tuning, "startAgents"),
		"buffer_send":            getStr(tuning, "bufferSend"),
		"buffer_size":            getStr(tuning, "bufferSize"),
		"max_lines_per_second":   getStr(tuning, "maxLinesPerSecond"),
		"timeout":                getStr(tuning, "timeout"),
		"enable_active_checks":   getStr(features, "enableActiveChecks") == "1",
		"active_check_servers":   csvToList(opnapi.ZabbixMultiSelectToCSV(features["activeCheckServers"])),
		"refresh_active_checks":  getStr(features, "refreshActiveChecks"),
		"enable_remote_commands": getStr(features, "enableRemoteCommands") == "1",
		"log_remote_commands":    getStr(features, "logRemoteCommands") == "1",
		"encryption":             getStr(features, "encryption"),
		"encryption_identity":    getStr(features, "encryptionidentity"),
		"encryption_psk":         getStr(features, "encryptionpsk"),
	}, nil
}

// pullZabbixUserParameter searches userparameters for an exact `key` match
// and returns the portable form. Returns (nil, nil) if not found.
func pullZabbixUserParameter(ctx context.Context, client *opnapi.Client, key string) (map[string]interface{}, error) {
	raw, err := client.GetZabbixUserParameterByKey(ctx, key)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	p := opnapi.ConvertZabbixUserParameterToAPI(raw)
	return map[string]interface{}{
		"key":           p.Key,
		"command":       p.Command,
		"enabled":       p.Enabled,
		"accept_params": p.AcceptParams,
	}, nil
}

// pullZabbixAlias searches aliases for an exact `key` match and returns the
// portable form. Returns (nil, nil) if not found.
func pullZabbixAlias(ctx context.Context, client *opnapi.Client, key string) (map[string]interface{}, error) {
	raw, err := client.GetZabbixAliasByKey(ctx, key)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	p := opnapi.ConvertZabbixAliasToAPI(raw)
	return map[string]interface{}{
		"key":           p.Key,
		"source_key":    p.SourceKey,
		"enabled":       p.Enabled,
		"accept_params": p.AcceptParams,
	}, nil
}

// parseHostDomainName parses "hostname.domain" format into separate parts.
// If no domain part is found, returns the full name as hostname and empty domain.
func parseHostDomainName(name string) (hostname, domain string) {
	// Find the first dot - everything before is hostname, after is domain
	idx := -1
	for i, c := range name {
		if c == '.' {
			idx = i
			break
		}
	}
	if idx == -1 {
		return name, ""
	}
	return name[:idx], name[idx+1:]
}
