package examples_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/soulbah/douve/internal/policy"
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
	snapshots := map[string]string{
		"actions_list":        "actions_list.json",
		"actions_get":         "actions_get.json",
		"actions_run_trigger": "actions_run_trigger.json",
		"get_job_logs":        "get_job_logs_actions.json",
	}
	githubProfile := strings.HasPrefix(name, "github-actions-") || name == "testdata/github-job-logs-opt-in.yaml"
	for _, toolName := range candidateTools {
		tool := policy.Tool{Name: toolName, InputSchema: json.RawMessage(`{"type":"object"}`)}
		if snapshot, ok := snapshots[toolName]; ok && githubProfile {
			path := filepath.Join("..", "internal", "policy", "testdata", "github-actions-v2.3.0", snapshot)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var captured policy.Tool
			if err := json.Unmarshal(raw, &captured); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
			if captured.Name != toolName || len(captured.InputSchema) == 0 || len(captured.OutputSchema) == 0 {
				t.Fatalf("incomplete or unexpected catalog snapshot: %s", path)
			}
			tool = captured
		}
		catalog = append(catalog, tool)
	}
	engine, err := policy.New(config, catalog)
	if err != nil {
		t.Fatalf("compile catalog for %s: %v", name, err)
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
		{"github-actions-dispatch.yaml", []string{"actions_list", "actions_get", "actions_run_trigger"}},
		{"github-actions-read-only.yaml", []string{"actions_list", "actions_get"}},
		{"testdata/github-job-logs-opt-in.yaml", []string{"get_job_logs"}},
		{"helm-diff.yaml", []string{"helm_diff"}},
		{"helm-diff-sbx.yaml", []string{"helm_diff"}},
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
		{"github-actions-dispatch.yaml", "actions_list", "workflow runs", `{"owner":"example-org","repo":"example-repo","method":"list_workflow_runs","resource_id":"validation.yml","page":1,"perPage":30}`, true},
		{"github-actions-dispatch.yaml", "actions_list", "artifact listing", `{"owner":"example-org","repo":"example-repo","method":"list_workflow_run_artifacts","resource_id":"validation.yml","page":1,"perPage":30}`, false},
		{"github-actions-dispatch.yaml", "actions_get", "approved run", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run","resource_id":"123456"}`, true},
		{"github-actions-dispatch.yaml", "actions_get", "raw logs url", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run_logs_url","resource_id":"123456"}`, false},
		{"github-actions-dispatch.yaml", "actions_get", "raw artifact", `{"owner":"example-org","repo":"example-repo","method":"download_workflow_run_artifact","resource_id":"123456"}`, false},
		{"github-actions-dispatch.yaml", "actions_get", "other run", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run","resource_id":"123457"}`, false},
		{"github-actions-dispatch.yaml", "get_job_logs", "text logs disabled", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200}`, false},
		{"github-actions-dispatch.yaml", "get_job_logs", "url only", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":false,"tail_lines":200}`, false},
		{"github-actions-dispatch.yaml", "get_job_logs", "other job", `{"owner":"example-org","repo":"example-repo","job_id":654322,"return_content":true,"tail_lines":200}`, false},
		{"github-actions-dispatch.yaml", "get_job_logs", "run mode", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":200,"run_id":123456}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "dispatch", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, true},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "cancel", `{"owner":"example-org","repo":"example-repo","method":"cancel_workflow_run","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "rerun", `{"owner":"example-org","repo":"example-repo","method":"rerun_workflow_run","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "rerun failed", `{"owner":"example-org","repo":"example-repo","method":"rerun_failed_jobs","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "delete logs", `{"owner":"example-org","repo":"example-repo","method":"delete_workflow_run_logs","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "wrong repository", `{"owner":"example-org","repo":"other","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "wrong workflow", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"deploy.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "wrong ref", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"branch","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "unknown input", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567","extra":"x"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "input type", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":42,"commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "missing input", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "extra root field", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","run_id":123456,"inputs":{"environment":"staging","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "wrong target", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"other","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "bad sha", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"staging","target":"example-chart","commit":"0123"}}`, false},
		{"github-actions-dispatch.yaml", "actions_run_trigger", "production", `{"owner":"example-org","repo":"example-repo","method":"run_workflow","workflow_id":"validation.yml","ref":"main","inputs":{"environment":"production","target":"example-chart","commit":"0123456789abcdef0123456789abcdef01234567"}}`, false},
		{"github-actions-read-only.yaml", "actions_list", "approved workflow runs", `{"owner":"example-org","repo":"example-repo","method":"list_workflow_runs","resource_id":"validation.yml","page":1,"perPage":30}`, true},
		{"github-actions-read-only.yaml", "actions_get", "approved run", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run","resource_id":"123456"}`, true},
		{"github-actions-read-only.yaml", "actions_list", "other repository", `{"owner":"example-org","repo":"other","method":"list_workflow_runs","resource_id":"validation.yml","page":1,"perPage":30}`, false},
		{"github-actions-read-only.yaml", "actions_get", "raw logs url", `{"owner":"example-org","repo":"example-repo","method":"get_workflow_run_logs_url","resource_id":"123456"}`, false},
		{"github-actions-read-only.yaml", "actions_run_trigger", "read-only cannot trigger", `{"owner":"example-org","repo":"example-repo","method":"run_workflow"}`, false},
		{"github-actions-read-only.yaml", "get_job_logs", "read-only cannot read unbounded logs", `{"owner":"example-org","repo":"example-repo","job_id":654321,"return_content":true,"tail_lines":50}`, false},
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
		{"helm-diff-sbx.yaml", "helm_diff", "synthetic target", `{"target":"synthetic"}`, true},
		{"helm-diff-sbx.yaml", "helm_diff", "other target", `{"target":"other"}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "missing target", `{}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "wrong type", `{"target":123}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "local source", `{"target":"synthetic","source":"local"}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "git source", `{"target":"synthetic","source":"git"}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "extra commit", `{"target":"synthetic","commit":"0123456789abcdef0123456789abcdef01234567"}`, false},
		{"helm-diff-sbx.yaml", "helm_diff", "duplicate target", `{"target":"synthetic","target":"other"}`, false},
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

func TestHelmDiffSandboxEnvironment(t *testing.T) {
	config, _ := loadProfile(t, "helm-diff-sbx.yaml")
	env, err := config.Environment([]string{
		"PATH=/synthetic/bin", "KUBECONFIG=synthetic-value", "SYNTHETIC_PRIVATE=synthetic-value",
	})
	if err != nil || !slices.Equal(env, []string{"PATH=/synthetic/bin"}) {
		t.Fatal("sandbox policy added environment passthrough")
	}
}

func TestGitHubLinkFieldsConfigured(t *testing.T) {
	for _, file := range []string{"github-actions-dispatch.yaml", "github-actions-read-only.yaml", "testdata/github-job-logs-opt-in.yaml"} {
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

func TestGitHubProfileOutputs(t *testing.T) {
	const run = `{"id":123456,"name":"validation","workflow_id":42,"run_number":1,"run_attempt":1,"status":"completed"}`
	cases := []struct {
		file, tool, valid, invalid string
	}{
		{"github-actions-read-only.yaml", "actions_list", `{"method":"list_workflow_runs","workflow_runs":{"total_count":0,"workflow_runs":[]}}`, `{"method":"list_workflow_runs","workflow_runs":{"total_count":"zero","workflow_runs":[]}}`},
		{"github-actions-read-only.yaml", "actions_get", `{"method":"get_workflow_run","workflow_run":` + run + `}`, `{"method":"get_workflow_run","workflow_run":{}}`},
		{"github-actions-read-only.yaml", "actions_get", `{"method":"get_workflow_run","workflow_run":{"id":123456,"name":"validation","workflow_id":42,"run_number":1,"run_attempt":1,"status":"completed","created_at":"2024-01-01T00:00:00Z"}}`, `{"method":"get_workflow_run","workflow_run":{"id":123456,"name":"validation","workflow_id":42,"run_number":1,"run_attempt":1,"status":"completed","created_at":"not-a-date"}}`},
		{"github-actions-dispatch.yaml", "actions_list", `{"method":"list_workflow_runs","workflow_runs":{"total_count":0,"workflow_runs":[]}}`, `{"method":"list_workflow_runs","workflow_runs":{"total_count":"zero","workflow_runs":[]}}`},
		{"github-actions-dispatch.yaml", "actions_get", `{"method":"get_workflow_run","workflow_run":` + run + `}`, `{"method":"get_workflow_run","workflow_run":{}}`},
		{"github-actions-dispatch.yaml", "actions_run_trigger", `{"method":"run_workflow","dispatch":{"inputs":{},"message":"ok","ref":"main","status":"accepted","status_code":204,"workflow_id":"validation.yml","workflow_type":"workflow_file"}}`, `{"method":"run_workflow","dispatch":{"status_code":"invalid"}}`},
		{"testdata/github-job-logs-opt-in.yaml", "get_job_logs", `{"job_id":654321,"logs_content":"synthetic","message":"ok","original_length":1}`, `{"job_id":654321,"logs_content":"synthetic"}`},
	}
	for _, tc := range cases {
		t.Run(tc.file+"/"+tc.tool, func(t *testing.T) {
			_, engine := loadProfile(t, tc.file)
			if err := engine.ValidateOutput(tc.tool, []byte(tc.valid)); err != nil {
				t.Fatalf("valid output rejected: %v", err)
			}
			if err := engine.ValidateOutput(tc.tool, []byte(tc.invalid)); err == nil {
				t.Fatal("invalid output accepted")
			}
		})
	}
}
