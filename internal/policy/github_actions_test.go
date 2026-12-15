package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitHubActionsV230Catalog(t *testing.T) {
	const policy = `
version: 1
tools:
  allow: [actions_list, actions_get, actions_run_trigger, get_job_logs]
  constraints:
    actions_list:
      type: object
      additionalProperties: false
      required: [method, owner, repo]
      properties:
        method: {type: string, enum: [list_workflows, list_workflow_jobs]}
        owner: {type: string, const: example-org}
        repo: {type: string, const: example-repo}
        resource_id: {type: string}
    actions_get:
      type: object
      additionalProperties: false
      required: [method, owner, repo, resource_id]
      properties:
        method: {type: string, enum: [get_workflow, get_workflow_job]}
        owner: {type: string, const: example-org}
        repo: {type: string, const: example-repo}
        resource_id: {type: string}
    actions_run_trigger:
      type: object
      additionalProperties: false
      required: [method, owner, repo, workflow_id, ref, inputs]
      properties:
        method: {type: string, const: run_workflow}
        owner: {type: string, const: example-org}
        repo: {type: string, const: example-repo}
        workflow_id: {type: string, const: test.yml}
        ref: {type: string, const: main}
        inputs:
          type: object
          additionalProperties: false
          required: [target]
          properties:
            target: {type: string, const: synthetic}
    get_job_logs:
      type: object
      additionalProperties: false
      required: [owner, repo, job_id, return_content, tail_lines]
      properties:
        owner: {type: string, const: example-org}
        repo: {type: string, const: example-repo}
        job_id: {type: integer, minimum: 1}
        return_content: {type: boolean, const: true}
        tail_lines: {type: integer, minimum: 1, maximum: 200}
`
	var catalog []Tool
	for _, file := range []string{"actions_list", "actions_get", "actions_run_trigger", "get_job_logs_actions"} {
		data, err := os.ReadFile(filepath.Join("testdata", "github-actions-v2.3.0", file+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			Name         string          `json:"name"`
			InputSchema  json.RawMessage `json:"inputSchema"`
			OutputSchema json.RawMessage `json:"outputSchema"`
		}
		if err := json.Unmarshal(data, &snapshot); err != nil {
			t.Fatal(err)
		}
		catalog = append(catalog, Tool(snapshot))
	}
	engine, err := New(loadTestPolicy(t, policy), catalog)
	if err != nil {
		t.Fatalf("public catalog rejected: %v", err)
	}

	for _, tc := range []struct {
		name, valid string
		invalid     []string
	}{
		{"actions_list", `{"method":"list_workflow_jobs","owner":"example-org","repo":"example-repo","resource_id":"7"}`,
			[]string{`{"method":"list_workflow_run_artifacts","owner":"example-org","repo":"example-repo"}`, `{"method":"list_workflows","owner":"other","repo":"example-repo"}`}},
		{"actions_get", `{"method":"get_workflow","owner":"example-org","repo":"example-repo","resource_id":"test.yml"}`,
			[]string{`{"method":"get_workflow_run_logs_url","owner":"example-org","repo":"example-repo","resource_id":"7"}`, `{"method":"download_workflow_run_artifact","owner":"example-org","repo":"example-repo","resource_id":"7"}`}},
		{"actions_run_trigger", `{"method":"run_workflow","owner":"example-org","repo":"example-repo","workflow_id":"test.yml","ref":"main","inputs":{"target":"synthetic"}}`,
			[]string{`{"method":"cancel_workflow_run","owner":"example-org","repo":"example-repo","workflow_id":"test.yml","ref":"main","inputs":{"target":"synthetic"}}`, `{"method":"run_workflow","owner":"example-org","repo":"example-repo","workflow_id":"test.yml","ref":"main","inputs":{"target":"synthetic","extra":true}}`}},
		{"get_job_logs", `{"owner":"example-org","repo":"example-repo","job_id":7,"return_content":true,"tail_lines":200}`,
			[]string{`{"owner":"example-org","repo":"example-repo","job_id":7,"return_content":false,"tail_lines":200}`, `{"owner":"example-org","repo":"example-repo","job_id":7,"return_content":true,"tail_lines":201}`}},
	} {
		t.Run(tc.name+"/call", func(t *testing.T) {
			if err := engine.ValidateCall(tc.name, []byte(tc.valid)); err != nil {
				t.Fatal("valid synthetic call rejected")
			}
			for _, input := range tc.invalid {
				if err := engine.ValidateCall(tc.name, []byte(input)); !errors.Is(err, ErrInvalidInput) {
					t.Fatal("out-of-policy call accepted")
				}
			}
		})
	}
	for _, tc := range []struct {
		name, valid string
		invalid     []string
	}{
		{"actions_list", `{"method":"list_workflow_jobs","workflow_jobs":{"total_count":1,"jobs":[{"id":7,"run_id":42,"name":"synthetic","status":"completed","created_at":"2024-02-29T12:30:45Z"}]}}`,
			[]string{`{"method":"list_workflow_jobs","workflow_jobs":{"total_count":1,"jobs":[{"id":7,"run_id":42,"name":"synthetic","status":"completed","created_at":"2023-02-29T12:30:45Z"}]}}`, `{"method":"list_workflow_jobs","workflow_jobs":{"total_count":1,"jobs":[{"run_id":42,"name":"synthetic","status":"completed"}]}}`}},
		{"actions_get", `{"method":"get_workflow","workflow":{"id":1,"name":"synthetic","created_at":"2024-01-01T10:00:00+01:00"}}`,
			[]string{`{"method":"get_workflow","workflow":{"created_at":"not-a-date"}}`, `{"method":"get_workflow","workflow":{"unknown":"value"}}`}},
		{"actions_run_trigger", `{"method":"run_workflow","dispatch":{"inputs":{"target":"synthetic"},"message":"ok","ref":"main","status":"created","status_code":201,"workflow_id":"test.yml","workflow_type":"workflow_file"}}`,
			[]string{`{"method":"run_workflow","dispatch":{"inputs":{},"message":"ok","ref":"main","status":"created","status_code":"201","workflow_id":"test.yml","workflow_type":"workflow_file"}}`}},
		{"get_job_logs", `{"job_id":7,"logs_content":"synthetic log","message":"ok","original_length":1}`,
			[]string{`{"job_id":7,"message":"ok","original_length":1}`, `{"job_id":7,"message":"ok","note":"url removed"}`}},
	} {
		t.Run(tc.name+"/output", func(t *testing.T) {
			if err := engine.ValidateOutput(tc.name, []byte(tc.valid)); err != nil {
				t.Fatal("valid synthetic output rejected")
			}
			for _, output := range tc.invalid {
				if err := engine.ValidateOutput(tc.name, []byte(output)); !errors.Is(err, ErrInvalidOutput) {
					t.Fatal("invalid or structurally incomplete output accepted")
				}
			}
		})
	}

	// Validate the real shared $defs target independently of the call policy.
	refOutput := `{"method":"rerun_workflow_run","rerun":{"message":"ok","run_id":7,"status":"ok","status_code":200}}`
	if err := engine.ValidateOutput("actions_run_trigger", []byte(refOutput)); err != nil {
		t.Fatal("valid referenced output rejected")
	}
	if err := engine.ValidateOutput("actions_run_trigger", []byte(strings.Replace(refOutput, `"run_id":7`, `"run_id":"7"`, 1))); !errors.Is(err, ErrInvalidOutput) {
		t.Fatal("invalid referenced output accepted")
	}

	// A URL-bearing upstream shape is valid before sanitization, but removing
	// its required URL makes the whole result invalid rather than forwarding it.
	urlOutput := `{"job_id":7,"logs_url":"https://example.invalid/synthetic","message":"ok","note":"synthetic"}`
	if err := engine.ValidateOutput("get_job_logs", []byte(urlOutput)); err != nil {
		t.Fatal("valid upstream URL-shaped output rejected")
	}
	if err := engine.ValidateOutput("get_job_logs", []byte(strings.Replace(urlOutput, `"logs_url":"https://example.invalid/synthetic",`, "", 1))); !errors.Is(err, ErrInvalidOutput) {
		t.Fatal("output with removed required URL accepted")
	}

	legacyData, err := os.ReadFile(filepath.Join("testdata", "github-actions-v2.3.0", "get_job_logs_legacy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		Name         string          `json:"name"`
		InputSchema  json.RawMessage `json:"inputSchema"`
		OutputSchema json.RawMessage `json:"outputSchema"`
	}
	if err := json.Unmarshal(legacyData, &legacy); err != nil || len(legacy.OutputSchema) != 0 {
		t.Fatal("legacy snapshot unexpectedly has an output schema")
	}
	legacyEngine, err := New(loadTestPolicy(t, policy), []Tool{Tool(legacy)})
	if err != nil || legacyEngine.ValidateCall("get_job_logs", []byte(`{"owner":"example-org","repo":"example-repo","job_id":7,"return_content":true,"tail_lines":200}`)) != nil {
		t.Fatal("legacy catalog or valid call rejected")
	}
	if err := legacyEngine.ValidateOutput("get_job_logs", []byte(`{"synthetic":"object"}`)); err != nil {
		t.Fatal("legacy output without a schema must remain an object-only check")
	}
}
