# Integration examples



## Profiles

| File | Intended scope | Important restriction |
|---|---|---|
| `kubernetes.yaml` | Pods, bounded logs, named deployments/statefulsets in `example` | No cluster selector, secrets, exec, proxy, or writes. Use one host-approved context; the server's `pods_list` is all-namespaces, so the profile uses `pods_list_in_namespace`. |
| `grafana.yaml` | Two fixed queries, two synthetic datasource UIDs, the last hour | Fixed query strings prevent arbitrary LogQL/PromQL and namespace changes. Tenant and datasource access must also be restricted by Grafana and the backend. |
| `github-actions-build.yaml` | One workflow's runs, one run, one dispatch | Owner, repo, workflow, ref, run ID and closed inputs are fixed. A valid SHA is not proof of trust. |
| `github-actions-run.yaml` | The same read-only Actions observations | No dispatch, cancel, rerun, delete or raw artifact tool. |
| `helm-diff.yaml` | `helm_diff` for one synthetic target and a full lowercase SHA | A policy is not the adapter, Git authorization or Kubernetes RBAC. BUILD only, and only after the adapter and all activation gates are validated. |

The run ID is intentionally fixed, not a range: an ID's numeric shape
does not prove it belongs to an approved workflow. Updating it requires an
approved host-controlled policy change. The profile does not make an
allowlisted `main` workflow safe: independently authorize the tested commit,
protect the workflow definition, constrain dispatch inputs, runners and
credentials, and review automatic push/PR triggers. A protected workflow ref
does not make the checked-out code trustworthy. Never execute untrusted code
with privileged CI credentials.

The GitHub profiles request protection of `logs_url`, `download_url`,
`archive_download_url` and `artifacts_url`; this is **configuration only**.
The existing policy package does not sanitize responses. A completed guard
must remove/mask sensitive references in all supported representations or
refuse the complete response, including when output-schema validation would
fail. It must also block unexpected capability-bearing links rather than assume
these field names cover every case. `get_job_logs` is deliberately excluded:
in the pinned server, `tail_lines` limits retained lines, but the server
[downloads and reads the whole log](https://github.com/github/github-mcp-server/blob/c6b62954c062b3ad779f4e208716e09cb4a723e0/pkg/github/actions.go)
using a [ring buffer](https://github.com/github/github-mcp-server/blob/c6b62954c062b3ad779f4e208716e09cb4a723e0/pkg/buffer/buffer.go)
with lines up to 10 MiB. The download uses `http.Get` without the call context;
a Guard response cap is not an upstream download or timeout bound. Only
reconsider logs after independently enforcing and validating source byte,
time and memory limits, output protection, and direct API/download restrictions.
The downstream CI must
publish sanitized text without raw Secrets, sensitive values or raw artifacts.

`testdata/github-job-logs-opt-in.yaml` is a synthetic **test-only** policy for
an explicitly bounded upstream source: it permits one repository and job,
requires `return_content: true` and a 1–200 line window, and excludes raw
downloads and all other tools. Its presence does not enable the capability.
The source must independently enforce an approved maximum transfer size,
per-line and total memory limits, and a real download deadline/cancellation;
the pinned GitHub server does not establish these guarantees. The policy's
`max_response_bytes` and `call_timeout` apply only when enforced by a
completed Guard; they do not bound work already occurring inside an upstream
server. Verify all controls, schema compatibility and safe handling of every
response representation before an operator considers enabling this policy.

An operator must replace every synthetic constant with an approved value in a
host-owned policy, validate the actual discovered schemas and identity scopes,
and protect policies, binaries, credentials and environment from the sandbox.
Do not use these examples as supplied in a live system. Policy is only one
layer: Kubernetes RBAC must deny Secrets, mutation, exec, attach, port-forward,
proxies, token creation and RBAC changes; Grafana IAM and datasource tenancy
must enforce the approved scope; GitHub and CI must enforce their own scopes.
Do not rely on read-only tool annotations or server flags as authorization.
Logs and Kubernetes workload objects can still contain secrets or sensitive
business data. Redaction is best-effort, not proof that data is safe to send to
a remote model.

## Upstream versions and compatibility

Public sources inspected on 2026-12-15; version references are not an
installation or a supply-chain approval:

| Component | Source revision | Evidence |
|---|---|---|
| Kubernetes MCP Server v0.2.0 | [`9d0816dbade31431162922a6513c78d78791b559`](https://github.com/containers/kubernetes-mcp-server/tree/9d0816dbade31431162922a6513c78d78791b559) | [Tool parameters and configuration](https://github.com/containers/kubernetes-mcp-server/blob/9d0816dbade31431162922a6513c78d78791b559/README.md); the v0.2.0 server uses host TOML configuration for `read_only`, not a `--read-only` CLI flag. |
| Grafana MCP v2.7.0 | [`3b2c782299dd8b96e71756b6960801525dc559d7`](https://github.com/grafana/mcp-grafana/tree/3b2c782299dd8b96e71756b6960801525dc559d7) | [Loki parameters](https://github.com/grafana/mcp-grafana/blob/3b2c782299dd8b96e71756b6960801525dc559d7/tools/loki.go), [Prometheus parameters](https://github.com/grafana/mcp-grafana/blob/3b2c782299dd8b96e71756b6960801525dc559d7/tools/prometheus.go). |
| GitHub MCP Server v2.3.0 | [`c6b62954c062b3ad779f4e208716e09cb4a723e0`](https://github.com/github/github-mcp-server/tree/c6b62954c062b3ad779f4e208716e09cb4a723e0) | [Actions schemas](https://github.com/github/github-mcp-server/tree/c6b62954c062b3ad779f4e208716e09cb4a723e0/pkg/github/__toolsnaps__) and [implementation](https://github.com/github/github-mcp-server/blob/c6b62954c062b3ad779f4e208716e09cb4a723e0/pkg/github/actions.go). |
| Helm Diff v3.15.16 | [`78bca1c5b52b88c7aa5e5de6311901a973b06d7c`](https://github.com/databus23/helm-diff/tree/78bca1c5b52b88c7aa5e5de6311901a973b06d7c) | [Local diff and merge options](https://github.com/databus23/helm-diff/blob/78bca1c5b52b88c7aa5e5de6311901a973b06d7c/README.md). |

At base `cebf25a`, the policy engine rejects upstream `format` and `$ref`. In
particular, GitHub v2.3.0 Actions output schemas contain these keywords; catalog
construction therefore fails closed until safely supported. Do not strip or
weaken the upstream schemas. Actual discovery, schema compatibility,
sanitization and invocation with these versions remain unverified. Review
licenses, vulnerabilities, release provenance and checksums for every
approved executable before installation, and pin the actual artifact digest,
not merely a mutable tag.

## Local Ansible validation

`ansible/validate.yml` is a synthetic, non-mutating assertion playbook using
`localhost`, local connection, no facts and no privilege escalation. With an
approved, pinned Ansible installation, an isolated non-root sandbox, no
credentials or external network, and only trusted plugins/configuration:

```sh
ansible-playbook -i localhost, --syntax-check examples/ansible/validate.yml
ansible-playbook -i localhost, --check examples/ansible/validate.yml
```

Syntax/check mode is not a security sandbox: loading Ansible configuration,
plugins, lookups or an untrusted playbook can execute code. Do not run
agent-controlled playbooks on the credentialed host or with production
identities. No deployment, inventory discovery or remote host is included.

## Evidence and limits

`go test ./examples` exercises these policy files with the real policy engine
and synthetic open input schemas, checking allows, denials, nested inputs,
scope and configured link fields. The dispatch and log input schemas also
reproduce the structure of the pinned snapshots, without output schemas. It does **not**
exercise upstream servers, actual discovery/output schemas, forwarding, output
redaction, RBAC, network isolation, CI execution or sandbox behavior. See
[`docker-sandboxes.md`](docker-sandboxes.md) for the additional activation
gates and local Helm workflow.

On 2026-12-15, the synthetic chart passed local `helm lint` and `helm template`
with Helm v3.14.3 and an isolated empty home. The installed Helm Diff v3.6.0 is
not the pinned version, so `helm diff local` was not exercised. Ansible and
`sbx` were unavailable; their example commands were not executed.
