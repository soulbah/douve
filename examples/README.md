# Choose a policy

| Task | Policy | What the agent can do |
| --- | --- | --- |
| Investigate a pod | [Kubernetes](kubernetes.yaml) | List pods, read up to 200 log lines per call, and inspect Deployments and StatefulSets in `example`. |
| Check service health | [Grafana](grafana.yaml) | Run the two predefined Loki and Prometheus queries over the last hour. |
| Inspect CI | [GitHub Actions](github-actions-read-only.yaml) | List runs of `validation.yml` and inspect run `123456`. |
| Start a validation run | [GitHub Actions with dispatch](github-actions-dispatch.yaml) | Also trigger `validation.yml` on `main` for the specified staging target. |
| Look up a customer | [Privacy](privacy.yaml) | Keep selected fields, mask email, and replace the customer ID with a stable pseudonym. [Set the key first](../docs/privacy.md). |
| Compare a chart | [Helm Diff](helm-diff.yaml) | Request a diff for one target and commit through a separate server that provides `helm_diff`. |
| Compare synthetic charts | [Helm Diff sandbox](helm-diff-sbx.yaml) | Permit only `helm_diff` with `{"target":"synthetic"}`. |

## Use the synthetic sandbox policy

Check the policy, then start a separately configured Helm Diff MCP server:

```sh
douve check examples/helm-diff-sbx.yaml
douve --config examples/helm-diff-sbx.yaml -- /path/to/helm-diff-mcp -config /path/to/server.yaml
```

The policy adds no environment passthrough; Douve still supplies its default
minimal environment. It does not configure or isolate the server or sandbox.

## Limit a log request

```sh
douve check examples/kubernetes.yaml
```

For `pods_log`, the policy accepts these arguments:

```json
{"namespace":"example","name":"api-7","tail":100}
```

Change `tail` to `201` or select a different namespace and Douve rejects the call before contacting the server. To adapt the policy, change the namespace in each tool’s constraints. The server’s credentials determine which pods it can read.

## Choose between the GitHub policies

The dispatch policy excludes cancellation, reruns and deletion. The workflow decides which commits are approved; the policy checks the commit ID’s format.

Both policies omit `get_job_logs` because GitHub MCP Server v2.3.0 downloads the entire log even when you request only the last few lines.
