package tasks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/netdefense-io/ndagent/internal/opnapi"
)

func newFakeZabbix(t *testing.T, enabled string) *opnapi.Client {
	t.Helper()
	multi := func(keys ...string) map[string]interface{} {
		m := map[string]interface{}{}
		for _, k := range keys {
			m[k] = map[string]interface{}{"value": k, "selected": 1}
		}
		return m
	}
	settings := map[string]interface{}{"zabbixagent": map[string]interface{}{
		"local": map[string]interface{}{"hostname": "fw"},
		"settings": map[string]interface{}{
			"main": map[string]interface{}{
				"enabled": enabled, "serverList": multi("10.0.0.1"), "listenPort": "10050",
				"listenIP": map[string]interface{}{}, "sourceIP": "", "listenBacklog": "",
				"syslogEnable": enabled, "logFileSize": "1", "sudoRoot": enabled,
				"debugLevel": map[string]interface{}{"val_3": map[string]interface{}{"selected": 1}},
			},
			"tuning": map[string]interface{}{
				"startAgents": "3", "bufferSend": "5", "bufferSize": "100",
				"maxLinesPerSecond": "20", "timeout": "3",
			},
			"features": map[string]interface{}{
				"enableActiveChecks": enabled, "activeCheckServers": map[string]interface{}{},
				"refreshActiveChecks": "120", "enableRemoteCommands": enabled,
				"logRemoteCommands": enabled, "encryption": "", "encryptionidentity": "", "encryptionpsk": "",
			},
		},
	}}
	rows := func(extra map[string]interface{}) map[string]interface{} {
		r := map[string]interface{}{"enabled": enabled, "key": "k", "acceptParams": enabled}
		for k, v := range extra {
			r[k] = v
		}
		return map[string]interface{}{"rows": []interface{}{r}}
	}
	mux := http.NewServeMux()
	serve := func(path string, body interface{}) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(body) })
	}
	serve("/zabbixagent/settings/get", settings)
	serve("/zabbixagent/settings/searchUserparameters/", rows(map[string]interface{}{"command": "echo"}))
	serve("/zabbixagent/settings/searchAliases/", rows(map[string]interface{}{"sourceKey": "src"}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return opnapi.NewClient(server.URL, "key", "secret", true)
}

// The kinds are the contract: NDDataModels refuses a string where it expects a
// boolean, so every pulled Zabbix field must survive json.Marshal as the kind
// asserted here, whatever OPNsense answered.
func TestPullZabbix_EmitsJSONKinds(t *testing.T) {
	const (
		kBool = "boolean"
		kStr  = "string"
		kList = "list"
	)
	// A list is null (empty multiselect) or an array of strings.
	kinds := map[string]map[string]string{
		"settings": {
			"enabled": kBool, "syslog_enable": kBool, "sudo_root": kBool,
			"enable_active_checks": kBool, "enable_remote_commands": kBool, "log_remote_commands": kBool,
			"server_list": kList, "listen_ip": kList, "active_check_servers": kList,
			"hostname": kStr, "listen_port": kStr, "source_ip": kStr, "listen_backlog": kStr,
			"log_file_size": kStr, "debug_level": kStr, "start_agents": kStr, "buffer_send": kStr,
			"buffer_size": kStr, "max_lines_per_second": kStr, "timeout": kStr,
			"refresh_active_checks": kStr, "encryption": kStr, "encryption_identity": kStr, "encryption_psk": kStr,
		},
		"userparameter": {"key": kStr, "command": kStr, "enabled": kBool, "accept_params": kBool},
		"alias":         {"key": kStr, "source_key": kStr, "enabled": kBool, "accept_params": kBool},
	}

	for _, enabled := range []string{"1", "0"} {
		t.Run("opnsense="+enabled, func(t *testing.T) {
			client := newFakeZabbix(t, enabled)
			ctx := context.Background()
			settings, err := pullZabbixSettings(ctx, client)
			if err != nil {
				t.Fatal(err)
			}
			up, err := pullZabbixUserParameter(ctx, client, "k")
			if err != nil || up == nil {
				t.Fatalf("userparameter = %v, %v", up, err)
			}
			alias, err := pullZabbixAlias(ctx, client, "k")
			if err != nil || alias == nil {
				t.Fatalf("alias = %v, %v", alias, err)
			}

			for name, content := range map[string]map[string]interface{}{"settings": settings, "userparameter": up, "alias": alias} {
				wire, err := json.Marshal(content)
				if err != nil {
					t.Fatal(err)
				}
				var decoded map[string]interface{}
				if err := json.Unmarshal(wire, &decoded); err != nil {
					t.Fatal(err)
				}
				if got, want := len(decoded), len(kinds[name]); got != want {
					t.Errorf("%s: %d fields, want %d: %s", name, got, want, wire)
				}
				for field, kind := range kinds[name] {
					v, present := decoded[field]
					if !present {
						t.Errorf("%s.%s missing", name, field)
						continue
					}
					if !hasKind(v, kind) {
						t.Errorf("%s.%s = %#v (%s), want %s", name, field, v, reflect.TypeOf(v), kind)
					}
				}
				for _, field := range []string{"enabled", "accept_params", "syslog_enable"} {
					if b, ok := decoded[field].(bool); ok && b != (enabled == "1") {
						t.Errorf("%s.%s = %v for OPNsense %q", name, field, b, enabled)
					}
				}
			}
		})
	}
}

func hasKind(v interface{}, kind string) bool {
	switch kind {
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "list":
		if v == nil {
			return true
		}
		l, ok := v.([]interface{})
		if !ok {
			return false
		}
		for _, e := range l {
			if _, ok := e.(string); !ok {
				return false
			}
		}
		return true
	}
	return false
}
