package examples_test

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"example.com/douve/internal/policy"
)

var candidateTools = []string{
	"pods_list_in_namespace", "pods_log", "resources_get", "pods_exec", "resources_create_or_update",
	"query_loki_logs", "query_prometheus", "update_dashboard",
	"actions_list", "actions_get", "get_job_logs", "actions_run_trigger", "download_workflow_run_artifact",
	"helm_diff", "helm_upgrade",
}

func loadProfile(t *testing.T, name string) (*policy.Config, *policy.Engine) {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	config, err := policy.Load(f)
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	var catalog []policy.Tool
	for _, name := range candidateTools {
		catalog = append(catalog, policy.Tool{Name: name, InputSchema: json.RawMessage(`{"type":"object"}`)})
	}
	engine, err := policy.New(config, catalog)
	if err != nil {
		t.Fatalf("compile synthetic catalog: %v", err)
	}
	return config, engine
}

func TestProfileAllowlists(t *testing.T) {
	profiles := []struct {
		file  string
		names []string
	}{
		{"kubernetes.yaml", []string{"pods_list_in_namespace", "pods_log", "resources_get"}},
		{"grafana.yaml", []string{"query_loki_logs", "query_prometheus"}},
		{"github-actions-build.yaml", []string{"actions_list", "actions_get", "actions_run_trigger"}},
		{"github-actions-run.yaml", []string{"actions_list", "actions_get"}},
		{"testdata/github-job-logs-opt-in.yaml", []string{"get_job_logs"}},
		{"helm-diff.yaml", []string{"helm_diff"}},
	}
	for _, profile := range profiles {
		t.Run(profile.file, func(t *testing.T) {
			_, engine := loadProfile(t, profile.file)
			for _, name := range candidateTools {
				if engine.Allowed(name) != slices.Contains(profile.names, name) {
					t.Errorf("unexpected availability for %s", name)
				}
			}
		})
	}
}

func TestProfileCalls(t *testing.T) {
	cases := []struct {
		file, tool, name, args string
		allow                  bool
	}{
		{"kubernetes.yaml", "pods_list_in_namespace", "namespaced page", `{"namespace":"example","limit":100}`, true},
		{"kubernetes.yaml", "pods_list_in_namespace", "other namespace", `{"namespace":"other","limit":10}`, false},
		{"kubernetes.yaml", "pods_list_in_namespace", "unbounded page", `{"namespace":"example","limit":0}`, false},
		{"kubernetes.yaml", "pods_list_in_namespace", "context override", `{"namespace":"example","limit":10,"context":"other"}`, false},
		{"kubernetes.yaml", "pods_log", "bounded log", `{"namespace":"example","name":"worker","tail":200}`, true},
		{"kubernetes.yaml", "pods_log", "unbounded log", `{"namespace":"example","name":"worker","tail":201}`, false},
		{"kubernetes.yaml", "pods_log", "missing tail", `{"namespace":"example","name":"worker"}`, false},
		{"kubernetes.yaml", "resources_get", "deployment", `{"namespace":"example","apiVersion":"apps/v1","kind":"Deployment","name":"worker"}`, true},
		{"kubernetes.yaml", "resources_get", "secret", `{"namespace":"example","apiVersion":"v1","kind":"Secret","name":"example"}`, false},
		{"kubernetes.yaml", "pods_exec", "exec", `{"namespace":"example","name":"worker","command":["id"]}`, false},
		{"grafana.yaml", "query_loki_logs", "bounded logs", `{"datasourceUid":"example-loki","logql":"{namespace=\"example\"}","startRfc3339":"now-1h","endRfc3339":"now","limit":50,"direction":"backward","queryType":"range"}`, true},
		{"grafana.yaml", "query_loki_logs", "other tenant query", `{"datasourceUid":"example-loki","logql":"{namespace=\"other\"}","startRfc3339":"now-1h","endRfc3339":"now","limit":50,"direction":"backward","queryType":"range"}`, false},
		{"grafana.yaml", "query_loki_logs", "other datasource", `{"datasourceUid":"other","logql":"{namespace=\"example\"}","startRfc3339":"now-1h","endRfc3339":"now","limit":50,"direction":"backward","queryType":"range"}`, false},
		{"grafana.yaml", "query_loki_logs", "long window", `{"datasourceUid":"example-loki","logql":"{namespace=\"example\"}","startRfc3339":"now-24h","endRfc3339":"now","limit":50,"direction":"backward","queryType":"range"}`, false},
		{"grafana.yaml", "query_loki_logs", "unbounded lines", `{"datasourceUid":"example-loki","logql":"{namespace=\"example\"}","startRfc3339":"now-1h","endRfc3339":"now","limit":101,"direction":"backward","queryType":"range"}`, false},
		{"grafana.yaml", "query_prometheus", "bounded metrics", `{"datasourceUid":"example-prometheus","expr":"sum(up{namespace=\"example\"})","startTime":"now-1h","endTime":"now","stepSeconds":60,"queryType":"range"}`, true},
		{"grafana.yaml", "query_prometheus", "different expression", `{"datasourceUid":"example-prometheus","expr":"up","startTime":"now-1h","endTime":"now","stepSeconds":60,"queryType":"range"}`, false},
		{"grafana.yaml", "query_prometheus", "small step", `{"datasourceUid":"example-prometheus","expr":"sum(up{namespace=\"example\"})","startTime":"now-1h","endTime":"now","stepSeconds":1,"queryType":"range"}`, false},
		{"github-actions-build.yaml", "actions_list", "workflow runs", `{"owner":"example-org","repo":"example-repo","method":"list_workflow_runs","resource_id":"validation.yml","page":1,"perPage":30}`, true},
		{"github-actions-build.yaml", "actions_list", "artifact listing", `{"owner":"example-org","repo":"example-repo","method":"list_workflow_run_artifacts","resource_id":"validation.yml","page":1,"perPage":30}`, false},
		{"github-actions-build.yaml", "actions_get", "approved run", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run","resource_id":"123456"}`, true},
		{"github-actions-build.yaml", "actions_get", "raw logs url", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run_logs_url","resource_id":"123456"}`, false},
		{"github-actions-build.yaml", "actions_get", "raw artifact", `{"owner":"example-org","repo":"example-repo","method":"download_workflow_run_artifact","resource_id":"123456"}`, false},
		{"github-actions-build.yaml", "actions_get", "other run", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run","resource_id":"123457"}`, false},
		{"github-actions-build.yaml", "get_job_logs", "text logs disabled", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200}`, false},
		{"github-actions-build.yaml", "get_job_logs", "url only", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":false,"tail_lines":200}`, false},
		{"github-actions-build.yaml", "get_job_logs", "other job", `{"owner":"example-org","repo":"example-repo","job_id":654322,"return_content":true,"tail_lines":200}`, false},
		{"github-actions-build.yaml", "get_job_logs", "run mode", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200,"run_id":123456}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "dispatch", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, true},
		{"github-actions-build.yaml", "actions_run_trigger", "cancel", `{"owner":"example-org","repo":"example-repo","method":"cancel_workflow_run","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "rerun", `{"owner":"example-org","repo":"example-repo","method":"rerun_workflow_run","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "rerun failed", `{"owner":"example-org","repo":"example-repo","method":"rerun_failed_jobs","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "delete logs", `{"owner":"example-org","repo":"example-repo","method":"delete_workflow_run_logs","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "wrong repository", `{"owner":"example-org","repo":"other","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "wrong workflow", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"deploy.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "wrong ref", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"branch","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "unknown input", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567","extra":"x"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "input type", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":42,"commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "missing input", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "extra root field", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","run_id":123456,"inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "wrong target", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"other","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "bad sha", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123"}}`, false},
		{"github-actions-build.yaml", "actions_run_trigger", "production", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"production","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-run.yaml", "actions_run_trigger", "run cannot trigger", `{"owner":"example-org","repo":"example-repo","method":"run_workflow"}`, false},
		{"github-actions-run.yaml", "get_job_logs", "run cannot read unbounded logs", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":50}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "approved text window", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200}`, true},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "url response", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":false,"tail_lines":200}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "omitted content flag", `{"owner":"example-org","repo":"example-repo","job_id":654321,"tail_lines":200}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "other repository", `{"owner":"example-org","repo":"other","job_id":654321,"return_content":true,"tail_lines":200}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "other job", `{"owner":"example-org","repo":"example-repo","job_id":654322,"return_content":true,"tail_lines":200}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "no tail", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "zero tail", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":0}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "large tail", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":201}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "string job id", `{"owner":"example-org","repo":"example-repo","job_id":"654321","return_content":true,"tail_lines":200}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", "failed jobs mode", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200,"failed_only":true,"run_id":123456}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "actions_get", "raw logs url", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run_logs_url","resource_id":"123456"}`, false},
		{"testdata/github-job-logs-opt-in.yaml", "actions_get", "raw artifact", `{"owner":"example-org","repo":"example-repo","method":"download_workflow_run_artifact","resource_id":"123456"}`, false},
		{"helm-diff.yaml", "helm_diff", "approved target", `{"target":"example-staging","commit":"0123456789abcdef0123456789abcdef01234567"}`, true},
		{"helm-diff.yaml", "helm_diff", "other target", `{"target":"other","commit":"0123456789abcdef0123456789abcdef01234567"}`, false},
		{"helm-diff.yaml", "helm_diff", "bad commit", `{"target":"example-staging","commit":"0123"}`, false},
		{"helm-diff.yaml", "helm_diff", "extra flag", `{"target":"example-staging","commit":"0123456789abcdef0123456789abcdef01234567","flags":["--show-secrets"]}`, false},
	}
	engines := map[string]*policy.Engine{}
	for _, tc := range cases {
		t.Run(tc.file+"/"+tc.name, func(t *testing.T) {
			engine := engines[tc.file]
			if engine == nil {
				_, engine = loadProfile(t, tc.file)
				engines[tc.file] = engine
			}
			err := engine.ValidateCall(tc.tool, []byte(tc.args))
			if (err == nil) != tc.allow {
				t.Fatalf("allow=%v, error=%v", tc.allow, err)
			}
		})
	}
}

func TestGitHubLinkFieldsConfigured(t *testing.T) {
	for _, file := range []string{"github-actions-build.yaml", "github-actions-run.yaml", "testdata/github-job-logs-opt-in.yaml"} {
		t.Run(file, func(t *testing.T) {
			config, _ := loadProfile(t, file)
			_, redaction, _ := config.Settings()
			for _, field := range []string{"logs_url", "download_url", "archive_download_url", "artifacts_url"} {
				if !slices.Contains(redaction.SensitiveFields, field) {
					t.Errorf("missing sensitive field %s", field)
				}
			}
		})
	}
}

func TestGitHubDocumentedInputSchemas(t *testing.T) {
	config, _ := loadProfile(t, "github-actions-build.yaml")
	// Input schema structure is from the v2.3.0 tool snapshot; the output
	// schema and upstream execution are intentionally excluded.
	const schema = `{"type":"object","properties":{"inputs":{"type":"object","properties":{}},"method":{"type":"string","enum":["run_workflow","rerun_workflow_run","rerun_failed_jobs","cancel_workflow_run","delete_workflow_run_logs"]},"owner":{"type":"string"},"ref":{"type":"string"},"repo":{"type":"string"},"run_id":{"type":"number"},"workflow_id":{"type":"string"}},"required":["method","owner","repo"]}`
	const args = `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`
	engine, err := policy.New(config, []policy.Tool{{Name: "actions_run_trigger", InputSchema: json.RawMessage(schema)}})
	if err != nil {
		t.Fatalf("compile documented input schema: %v", err)
	}

	if err := engine.ValidateCall("actions_run_trigger", []byte(args)); err != nil {
		t.Fatalf("documented input rejected: %v", err)
	}
}

func TestGitHubDocumentedLogInputSchema(t *testing.T) {
	config, _ := loadProfile(t, "testdata/github-job-logs-opt-in.yaml")
	const schema = `{"type":"object","properties":{"failed_only":{"type":"boolean"},"job_id":{"type":"number"},"owner":{"type":"string"},"repo":{"type":"string"},"return_content":{"type":"boolean"},"run_id":{"type":"number"},"tail_lines":{"type":"number","default":500}},"required":["owner","repo"]}`
	const args = `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200}`
	engine, err := policy.New(config, []policy.Tool{{Name: "get_job_logs", InputSchema: json.RawMessage(schema)}})
	if err != nil {
		t.Fatalf("compile documented input schema: %v", err)
	}
	if err := engine.ValidateCall("get_job_logs", []byte(args)); err != nil {
		t.Fatalf("documented input rejected: %v", err)
	}
}
