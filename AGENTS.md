# Conventions

## Scope

- Stay generic: no default, test or doc may assume a particular cluster, CNI or provider.
- Treat every node the same.
- Every probe, alert rule, threshold and severity is configurable in `values.yaml`.

## Code

- Prefer clear names and small functions over comments.
- Comments say why, never what. Keep them rare and short.
- Write code, comments, commits and docs in English, concise but complete.

## Commits

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/); they drive the version and changelog.
- State the key change and its intent. Add a body only when the reason isn't obvious.
- Commit with the configured git identity. Add no AI signatures or co-author trailers to commits or pull requests.

## Layout

- `cmd/`, `internal/`: the prober. `internal/config` is its contract with the chart and rejects unknown keys.
- `charts/kube-netcheck/`: the chart. Alert rules live in `templates/rules/`.
- `test/`: alert behavior and end-to-end tests. The `Makefile` lists every check; run those that cover your change.
