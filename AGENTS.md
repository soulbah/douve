# Agent guidance

- Read `README.md` and `CONTRIBUTING.md` before changing the project.
- Preserve existing work. Use a focused branch named `type/description`; open a GitHub issue for each distinct defect and link its focused PR.
- Publish, deploy, or merge only when authorized; follow repository protections.
- Use `type(scope): subject` for commits and PR titles. Squash-merge with the same title after required reviews and CI pass.
- Keep code, comments, fixtures, and public documentation in English. Use synthetic data; never include secrets or local, account, network, or organization details.
- Douve is an MCP proxy, not an isolation boundary. Keep deployment and access controls external and product logic provider-agnostic.
- Fail closed. Bound input before parsing; never relay raw untrusted responses, metadata, stderr, or errors. Advertise only supported MCP capabilities.
- Reuse existing code and pinned dependencies. Review APIs, licenses, and vulnerabilities before upgrades.
- Work in small end-to-end slices: inspect, implement, add focused regression checks, run `make check` and `make verify`, then review the actual diff. Report checks that could not run.
- Keep documentation concise, accurate, and verifiable. Do not claim readiness without evidence.
