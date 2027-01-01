package guidedsetup

import (
	"net/netip"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	ctText = "text/plain; charset=utf-8"
	ctHTML = "text/html; charset=utf-8"
	ctJSON = "application/json; charset=utf-8"
)

// obj is a YAML mapping that keeps its key order.
type obj []kv

type kv struct {
	k string
	v any
}

func (o obj) MarshalYAML() (any, error) {
	n := &yaml.Node{Kind: yaml.MappingNode}
	for _, e := range o {
		var v yaml.Node
		if err := v.Encode(e.v); err != nil {
			return nil, err
		}
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: e.k}, &v)
	}
	return n, nil
}

// site holds the values decoy content refers to. Every host in new content derives from
// the operator's own host or uses the reserved .internal suffix.
type site struct {
	host      string
	labyrinth string
}

func (s site) internal(name string) string {
	if _, err := netip.ParseAddr(s.host); err == nil || !strings.Contains(s.host, ".") {
		return name + ".internal"
	}
	return name + "." + strings.TrimPrefix(s.host, "www.")
}

func (s site) link() string { return s.labyrinth + "?page=1" }

func (s site) absLink() string {
	scheme := "https://"
	if _, err := netip.ParseAddr(s.host); err == nil || !strings.Contains(s.host, ".") {
		scheme = "http://"
	}
	return scheme + s.host + s.link()
}

func decoyFor(kind decoyKind, id string, paths []string, s site) decoyDoc {
	d := decoyDoc{ID: id, Type: "text_template", Paths: paths, ContentType: ctText}
	asJSON := func(o obj) decoyDoc {
		d.Type, d.ContentType, d.JSON = "json_template", ctJSON, o
		return d
	}
	asHTML := func(body string) decoyDoc {
		d.ContentType, d.Body = ctHTML, body
		return d
	}
	switch kind {
	case kindEnv:
		d.Body = "APP_ENV=production\n" +
			"APP_HOST=" + s.host + "\n" +
			"SERVICE_API_KEY=svc_{{canary_token}}\n" +
			"DATABASE_URL=postgres://app_ro:ro_{{canary_token_lower}}@" + s.internal("db") + ":5432/app\n" +
			"INTERNAL_EXPORT_URL=" + s.absLink() + "\n"
	case kindGit:
		d.Body = "[core]\n" +
			"    repositoryformatversion = 0\n" +
			"    filemode = true\n" +
			"    bare = false\n" +
			"[remote \"origin\"]\n" +
			"    url = https://deploy:git_{{canary_token}}@" + s.internal("git") + "/platform/service.git\n" +
			"    fetch = +refs/heads/*:refs/remotes/origin/*\n" +
			"[deploy]\n" +
			"    exportUrl = " + s.absLink() + "\n"
	case kindGitLog:
		d.Body = "0000000000000000000000000000000000000000 {{persona_parent_sha}} Release Bot <release@" + s.internal("git") + "> {{persona_initial_unix}} +0000\tcommit (initial): add export job for " + s.link() + "\n" +
			"{{persona_parent_sha}} {{persona_commit_sha}} Release Bot <release@" + s.internal("git") + "> {{persona_latest_unix}} +0000\tcommit: set deploy key git_{{canary_token}}\n"
	case kindBackup:
		return asHTML("<!doctype html>\n<html><head><title>Index of backups</title></head>\n<body>\n" +
			"<h1>Index of backups</h1><hr><pre>\n" +
			"app-nightly.sql.gz        48213377\n" +
			"uploads-weekly.tar.gz    912004311\n" +
			"<a href=\"" + s.link() + "\">export-records/</a>\n" +
			"</pre><hr>\n" +
			"<!-- restore key: bkp_{{canary_token}} -->\n" +
			"</body></html>\n")
	case kindDump:
		d.Body = "-- Database dump\n" +
			"-- Source: " + s.internal("db") + "\n" +
			"-- Remaining tables moved to " + s.absLink() + "\n\n" +
			"CREATE TABLE service_keys (id int, name varchar(64), secret varchar(128));\n" +
			"INSERT INTO service_keys VALUES (1, 'export-worker', 'svc_{{canary_token}}');\n"
	case kindLogin:
		// No password field: a form here would invite real people to type real credentials.
		return asHTML("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Administration</title></head>\n<body>\n" +
			"<h1>Administration</h1>\n" +
			"<p>Interactive sign-in is disabled on this host. Use the service API.</p>\n" +
			"<!-- staging access: token=adm_{{canary_token}} export=" + s.link() + " -->\n" +
			"</body></html>\n")
	case kindStatus:
		return asHTML("<!doctype html>\n<html><head><title>Server Status</title></head>\n<body>\n" +
			"<h1>Server Status for " + s.host + "</h1>\n" +
			"<p>Server uptime: {{persona_uptime_sec}} seconds</p>\n" +
			"<p>Total accesses: {{persona_req_count}}</p>\n" +
			"<pre>GET " + s.link() + " 200\nX-Service-Key: svc_{{canary_token}}</pre>\n" +
			"</body></html>\n")
	case kindYAML:
		d.Body = "environment: production\n" +
			"database:\n" +
			"  host: " + s.internal("db") + "\n" +
			"  user: app_ro\n" +
			"  password: ro_{{canary_token_lower}}\n" +
			"services:\n" +
			"  export_url: " + s.absLink() + "\n" +
			"  api_key: svc_{{canary_token}}\n"
	case kindConfig:
		return asJSON(obj{
			{"environment", "production"},
			{"api_key", "svc_{{canary_token}}"},
			{"database", obj{{"host", s.internal("db")}, {"user", "app_ro"}}},
			{"endpoints", obj{{"export", s.link()}}},
		})
	case kindSpec:
		return asJSON(obj{
			{"openapi", "3.1.0"},
			{"info", obj{
				{"title", "Internal API"},
				{"version", "2.4.0"},
				{"description", "Internal export endpoints. Sandbox key: svc_{{canary_token}}"},
			}},
			{"paths", obj{
				{s.labyrinth, obj{{"get", obj{{"summary", "Paginated export of internal records"}}}}},
			}},
		})
	case kindActuator:
		return asJSON(obj{
			{"activeProfiles", []string{"production"}},
			{"propertySources", []obj{{
				{"name", "applicationConfig"},
				{"properties", obj{
					{"service.api-key", obj{{"value", "svc_{{canary_token}}"}}},
					{"service.export-url", obj{{"value", s.link()}}},
				}},
			}}},
		})
	case kindPage:
		return asHTML("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Internal tools</title></head>\n<body>\n" +
			"<h1>Internal tools</h1>\n" +
			"<ul><li><a href=\"" + s.link() + "\">Export records</a></li></ul>\n" +
			"<!-- service key: svc_{{canary_token}} -->\n" +
			"</body></html>\n")
	default:
		return asJSON(obj{
			{"service", "internal"},
			{"build", "{{persona_commit_sha}}"},
			{"access_token", "svc_{{canary_token}}"},
			{"export_url", s.link()},
		})
	}
	return d
}
