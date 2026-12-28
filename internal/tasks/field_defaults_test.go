package tasks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netdefense-io/ndagent/internal/opnapi"
)

// pinnedSnippetFieldDefaultsSHA256 is the digest of NDDataModels'
// tests/fixtures/snippet-field-defaults/vectors.json (v1.60.1), written out
// here and not read from the file: the copy in testdata must stay
// byte-identical to it, and a change is a deliberate re-copy, never an edit.
const pinnedSnippetFieldDefaultsSHA256 = "d92bc0d9cc023c7fbf82df7622356f1372c63673ec882f912ebc14ff1992bd38"

type fieldDefaultVector struct {
	Type    string      `json:"type"`
	Key     string      `json:"key"`
	Kind    string      `json:"kind"`
	Default interface{} `json:"default"`
}

func readFieldDefaultVectors(t *testing.T) []fieldDefaultVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "snippet-field-defaults", "vectors.json"))
	if err != nil {
		t.Fatalf("shared test data is missing: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != pinnedSnippetFieldDefaultsSHA256 {
		t.Fatalf("vectors.json sha256 = %s, want %s: the file must stay byte-identical to NDDataModels' copy", got, pinnedSnippetFieldDefaultsSHA256)
	}
	var doc struct {
		Schema  int                  `json:"schema"`
		Kind    string               `json:"kind"`
		Vectors []fieldDefaultVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode shared vectors: %v", err)
	}
	if doc.Schema != 1 || doc.Kind != "snippet-field-defaults" || len(doc.Vectors) == 0 {
		t.Fatalf("schema %d kind %q with %d vectors", doc.Schema, doc.Kind, len(doc.Vectors))
	}
	return doc.Vectors
}

// wireText is a snippet value in the form the agent writes it: a boolean as
// "1"/"0", a list joined, text as it is.
func wireText(t *testing.T, v interface{}) string {
	t.Helper()
	switch value := v.(type) {
	case string:
		return value
	case bool:
		return opnapi.BoolToOPNsense(value)
	case []interface{}:
		parts := make([]string, len(value))
		for i, item := range value {
			parts[i] = wireText(t, item)
		}
		return strings.Join(parts, ",")
	}
	t.Fatalf("unexpected value %#v", v)
	return ""
}

func oneSnippet(configType, content string) map[string]interface{} {
	return map[string]interface{}{"snippets": []interface{}{map[string]interface{}{
		"config_type":   configType,
		"snippet_name":  "defaults",
		"template_name": []interface{}{"defaults"},
		"content":       content,
	}}}
}

// wireFields marshals a write body and reads its keys back as text.
func wireFields(t *testing.T, v interface{}) map[string]string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for key, value := range m {
		if value != nil {
			out[key] = wireText(t, value)
		}
	}
	return out
}

func renamed(fields map[string]string, snippetKeyToWire map[string]string) map[string]string {
	for snippetKey, wireKey := range snippetKeyToWire {
		if value, ok := fields[wireKey]; ok {
			fields[snippetKey] = value
		}
	}
	return fields
}

// must reads a value and its error: must(f())(t).
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

const defaultsUUID = "221f3268-0000-4000-8000-000000000001"

// writtenForLeftOutFields is, per snippet type, what the agent writes for a
// snippet that carries only its required fields, keyed by snippet key. Each
// goes through the same parse and conversion the SYNC path uses.
var writtenForLeftOutFields = map[string]func(t *testing.T) map[string]string{
	"UNBOUND_HOST_OVERRIDE": func(t *testing.T) map[string]string {
		p := must(parseHostOverrideContent(`{"uuid":"`+defaultsUUID+`","hostname":"h","domain":"example.com"}`, nil))(t)
		return wireFields(t, opnapi.ConvertToOPNHostOverride(p))
	},
	"UNBOUND_DOMAIN_FORWARD": func(t *testing.T) map[string]string {
		p := must(parseDomainForwardContent(`{"uuid":"`+defaultsUUID+`","domain":"example.com","server":"192.0.2.1"}`, nil))(t)
		return wireFields(t, opnapi.ConvertToOPNDomainForward(p))
	},
	"UNBOUND_HOST_ALIAS": func(t *testing.T) map[string]string {
		p := must(parseHostAliasContent(`{"uuid":"`+defaultsUUID+`","hostname":"a","domain":"example.com","parent_hostname":"h","parent_domain":"example.com"}`, nil))(t)
		return wireFields(t, opnapi.ConvertToOPNHostAlias(p, defaultsUUID))
	},
	"UNBOUND_ACL": func(t *testing.T) map[string]string {
		p := must(parseUnboundACLContent(`{"uuid":"`+defaultsUUID+`","name":"acl","action":"allow"}`, nil))(t)
		return wireFields(t, opnapi.ConvertToOPNACL(p))
	},
	"USER": func(t *testing.T) map[string]string {
		p := must(parseUserContent(`{"name":"nd-defaults"}`, nil))(t)
		if p.ContentError != "" {
			t.Fatal(p.ContentError)
		}
		return renamed(wireFields(t, opnapi.ConvertAPIToUser(p, nil, nil)), map[string]string{"groups": "group_memberships"})
	},
	"GROUP": func(t *testing.T) map[string]string {
		p := must(parseGroupContent(`{"name":"nd-defaults"}`, nil))(t)
		if p.ContentError != "" {
			t.Fatal(p.ContentError)
		}
		fields := renamed(wireFields(t, opnapi.ConvertAPIToGroup(p, nil, nil)), map[string]string{"members": "member"})
		// No OPNsense field: it decides whether the agent writes the members.
		fields["external_members"] = opnapi.BoolToOPNsense(p.ExternalMembers)
		return fields
	},
	"AUTH_SERVER": func(t *testing.T) map[string]string {
		c := must(parseAuthServerContent(`{"name":"nd-defaults","type":"ldap"}`))(t)
		fields := wireFields(t, must(c.helperFields())(t))
		// The helper decides these two, and AuthServerAlgoTest.php pins
		// both: buildEffectiveFields writes an empty ldap_attr_memberof as
		// LDAP_ATTR_MEMBEROF_DEFAULT, and composeExclusionQuery turns an
		// empty ldap_extended_query into `&(objectClass=*)` followed by one
		// exclusion per reserved name. The helper always reserves root,
		// netdefense-agent and netdefense-readonly, so the device holds the
		// exclusions too; `objectClass=*` stands in for the user's query.
		if fields["ldap_attr_memberof"] == "" {
			fields["ldap_attr_memberof"] = "memberOf"
		}
		if fields["ldap_extended_query"] == "" {
			fields["ldap_extended_query"] = "objectClass=*"
		}
		return fields
	},
	"ZABBIX_SETTINGS": func(t *testing.T) map[string]string {
		p := must(parseAPIZabbixSettings(oneSnippet("ZABBIX_SETTINGS", `{}`)))(t)
		body := opnapi.BuildZabbixSettings(*p)
		m, tu, f := body.Settings.Main, body.Settings.Tuning, body.Settings.Features
		return map[string]string{
			"hostname": body.Local.Hostname, "enabled": m.Enabled, "server_list": m.ServerList,
			"listen_port": m.ListenPort, "listen_ip": m.ListenIP, "source_ip": m.SourceIP,
			"listen_backlog": m.ListenBacklog, "syslog_enable": m.SyslogEnable, "log_file_size": m.LogFileSize,
			"debug_level": strings.TrimPrefix(m.DebugLevel, "val_"), "sudo_root": m.SudoRoot,
			"start_agents": tu.StartAgents, "buffer_send": tu.BufferSend, "buffer_size": tu.BufferSize,
			"max_lines_per_second": tu.MaxLinesPerSecond, "timeout": tu.Timeout,
			"enable_active_checks": f.EnableActiveChecks, "active_check_servers": f.ActiveCheckServers,
			"refresh_active_checks": f.RefreshActiveChecks, "enable_remote_commands": f.EnableRemoteCommands,
			"log_remote_commands": f.LogRemoteCommands, "encryption": f.Encryption,
			"encryption_identity": f.EncryptionIdentity, "encryption_psk": f.EncryptionPSK,
		}
	},
	"ZABBIX_USERPARAMETER": func(t *testing.T) map[string]string {
		p := must(parseAPIZabbixUserParameters(oneSnippet("ZABBIX_USERPARAMETER", `{"key":"nd-defaults"}`)))(t)
		return renamed(wireFields(t, opnapi.ConvertToOPNZabbixUserParameter(p[0])), map[string]string{"accept_params": "acceptParams"})
	},
	"ZABBIX_ALIAS": func(t *testing.T) map[string]string {
		p := must(parseAPIZabbixAliases(oneSnippet("ZABBIX_ALIAS", `{"key":"nd-defaults"}`)))(t)
		return renamed(wireFields(t, opnapi.ConvertToOPNZabbixAlias(p[0])), map[string]string{
			"accept_params": "acceptParams", "source_key": "sourceKey",
		})
	},
	"CROWDSEC_SETTINGS": func(t *testing.T) map[string]string {
		// The device holds the opposite of every default, so the one set the
		// sync makes carries every key the snippet leaves out.
		f, client := newFakeCrowdsec(t)
		for key, value := range crowdsecDefaults {
			switch value {
			case "1":
				f.model[key] = "0"
			case "0":
				f.model[key] = "1"
			default:
				f.model[key] = "set by hand"
			}
		}
		desired := must(parseAPICrowdsecSettings(oneSnippet("CROWDSEC_SETTINGS", `{}`)))(t)
		r := executeSyncCrowdsec(context.Background(), client, desired)
		if !r.Success || len(f.sets) != 1 {
			t.Fatalf("result %+v, sets %v", r, f.sets)
		}
		return f.sets[0]
	},
	"CRON": func(t *testing.T) map[string]string {
		jobs := must(parseAPICron(oneSnippet("CRON", `{"description":"defaults","command":"firmware poll"}`)))(t)
		return jobs[0].Body
	},
}

// TestSnippetFieldDefaults_TheAgentWritesTheCataloguesDefaults holds what the
// agent writes for a field a snippet leaves out to the default the field
// catalogue gives it, for every vector.
func TestSnippetFieldDefaults_TheAgentWritesTheCataloguesDefaults(t *testing.T) {
	vectors := readFieldDefaultVectors(t)
	written := map[string]map[string]string{}
	for _, v := range vectors {
		observe, ok := writtenForLeftOutFields[v.Type]
		if !ok {
			t.Errorf("%s: no probe for this snippet type", v.Type)
			continue
		}
		if v.Kind != "opnsense" && v.Kind != "value" {
			t.Errorf("%s.%s: unknown kind %q", v.Type, v.Key, v.Kind)
		}
		if written[v.Type] == nil {
			written[v.Type] = observe(t)
		}
		got, ok := written[v.Type][v.Key]
		if !ok {
			t.Errorf("%s.%s: the agent writes no such field", v.Type, v.Key)
			continue
		}
		want := wireText(t, v.Default)
		if got != want {
			t.Errorf("%s.%s (%s): the agent writes %q, the catalogue's default is %q", v.Type, v.Key, v.Kind, got, want)
		}
	}
}
