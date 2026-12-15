# Example policies and local fixtures

These are synthetic starting points, not deployable defaults. Do not connect
them to real infrastructure. The `douve` CLI currently assembles a stdio
proxy, policy engine, bounded transport, and response sanitizer, but this
development spike is not production-ready and is not an operating-system
sandbox. Run `douve check <path>` to validate a policy without
starting an upstream process.

Without a policy, every discovered tool is eligible, so this is **not** a
read-only mode and has no business allowlist. When a policy is loaded, an
absent or empty tool allowlist authorizes no tools. Select and review a policy
deliberately rather than relying on the absence of one.

For a local synthetic process, use the test server only with synthetic inputs:

```sh
go build -trimpath -o bin/synthetic-server ./testdata/mcp-server
go run ./cmd/douve -- ./bin/synthetic-server
```

The test server is deliberately unprotected; `douve` remains a spike and
must not be treated as a production security boundary.

| File | Intended access | Important boundary |
| --- | --- | --- |
| `kubernetes.yaml` | Selected reads in one namespace | Constraints apply to requests, not to the contents of logs or objects. |
| `grafana.yaml` | Selected Loki and Prometheus queries | Results can contain untrusted content and sensitive queries. |
| `github-actions-read-only.yaml` | Selected workflow and run observations | No dispatch, cancel, rerun, delete or raw artifact tool. |
| `github-actions-dispatch.yaml` | The same observations and one workflow dispatch | Owner, repo, workflow, ref, run ID and closed inputs are fixed. A valid SHA is not proof of trust. |
| `helm-diff.yaml` | `helm_diff` for one synthetic target and a full lowercase SHA | A policy is not the adapter, Git authorization or Kubernetes RBAC. |
| `privacy.yaml` | Optional synthetic business-field protection | Requires a dedicated host key; see the [privacy guide](../docs/privacy.md). |

The fixed run ID is not a range: its numeric shape does not establish that it
belongs to the allowed workflow. GitHub's pinned `actions_get` and
`actions_list` tools expose discriminators, so policies constrain `method` as
well as the repository and resource. The dispatch policy accepts only
`run_workflow`; it does not permit cancel, rerun or delete. A workflow must
constrain its own execution and validate the revision it receives.

The GitHub examples are checked against the pinned `github/github-mcp-server`
v2.3.0 catalog snapshots in `internal/policy/testdata/github-actions-v2.3.0`.
The tests exercise the policy engine against both input and output schemas; the
engine supports a bounded subset of local references and `date-time`. Schema
validation does not prove that a response belongs to a particular request.
The proxy applies bounded sanitization to the supported result and catalog
representations, but detection is best-effort and does not guarantee removal
of every secret or make returned links safe. Recheck tool contracts on any
upstream upgrade. See
`internal/policy/README.md` for the supported schema subset.

The other policy examples were based on the public Kubernetes MCP Server
[v0.2.0](https://github.com/containers/kubernetes-mcp-server/tree/9d0816dbade31431162922a6513c78d78791b559)
and Grafana MCP
[v2.7.0](https://github.com/grafana/mcp-grafana/tree/3b2c782299dd8b96e71756b6960801525dc559d7)
contracts, but their tests use synthetic open schemas rather than actual
discovery. These references are not supply-chain approval; review licenses,
vulnerabilities, provenance and artifact digests before installation.

`get_job_logs` is absent from both GitHub policies. The pinned server downloads
the entire upstream log before keeping a bounded tail, so the proxy's response
limit cannot bound that upstream download. The test-only
`testdata/github-job-logs-opt-in.yaml` illustrates explicit authorization, not
a safe default. Enable it only with independently verified upstream transfer
and memory limits, per-line limits, real deadlines and cancellation, and
network, identity and content controls. The future response limit and timeout
cannot bound work already happening upstream. Raw artifact and log URLs are not
safe paths to follow automatically.

## Before connecting to real systems

- Replace all synthetic identifiers, verify policies against the actual upstream
  catalog, and test allowed and rejected cases in a non-production environment.
- Use separate least-privilege upstream identities for the capabilities granted;
  enforce repository permissions, Kubernetes RBAC and credential scopes
  independently. Protect policy files, credentials, binaries and their update
  paths against unauthorized changes. Deny unauthorized cluster mutations,
  secret access, exec, proxy and privilege changes; restrict datasource tenancy.
- Restrict network routes and process access externally, including egress and
  access to local credentials. A policy alone is not network isolation.
- Treat tool results, logs, dashboard queries and links as untrusted. Do not
  expose raw artifact paths or follow returned URLs automatically. Validate
  redaction, response-size limits and failure handling end to end first.
- Constrain CI triggers, runners, credentials and workflow inputs separately.
  Never execute untrusted code with privileged CI credentials. A commit SHA,
  schema or tool allowlist does not establish that code, output or an execution
  is safe.

## Optional Helm adapter

`helm-diff.yaml` is only a policy example. Do not register an adapter until its
own activation gates are implemented and verified: authorized revision and
checkout, isolated execution, allowlisted commands and paths, bounded resources
and output, secret-safe errors, and independent Git and Kubernetes permissions.
Those controls do not yet exist here.

The local chart fixture needs no credentials or cluster. With Helm installed,
no credentials or cluster access, and trusted plugins and dependencies only,
the following commands render locally; `helm lint` also checks chart structure.
This is not evidence that an adapter, RBAC, network isolation or production
rendering is safe:

```sh
helm lint examples/testdata/chart
helm template synthetic examples/testdata/chart
```

Server-side dry runs, plugins, lookups, dependencies and template functions can
contact infrastructure or execute code. Do not use them with untrusted charts.
For local comparison, verify the Helm Diff plugin and Helm versions together;
its `helm diff local` values apply to both charts. If values differ, render
separately and compare protected outputs. Client-side rendering does not model
server admission or defaulting. Do not enable a connected adapter if its
release-storage permissions would expose unrelated releases.

## Ansible and synthetic inputs

`ansible/validate.yml` is a synthetic local assertion playbook, not an MCP
server. With a trusted Ansible installation and configuration, no credentials or
external network, it can be checked without deploying:

```sh
ansible-playbook -i localhost, --syntax-check examples/ansible/validate.yml
ansible-playbook -i localhost, --check examples/ansible/validate.yml
```

Ansible plugins, lookups and playbooks can execute code; never run untrusted
material on a privileged controller. The Go tests use synthetic catalogs and
inputs, except for the pinned GitHub schema snapshots described above; no real
service or infrastructure is contacted.
