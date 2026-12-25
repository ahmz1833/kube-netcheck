# Contributing

Bug reports, ideas and pull requests are welcome. Please open an issue before a large change.

## Set up

You need Go, Helm 3.19 or newer with [helm-unittest](https://github.com/helm-unittest/helm-unittest), and [golangci-lint](https://golangci-lint.run). Alert tests also need `promtool` and `yq`; end-to-end tests need Docker or Podman and [kind](https://kind.sigs.k8s.io).

| Command | Checks |
|---|---|
| `make test` | Go tests |
| `make lint` | Go lint |
| `make chart` | Chart lint and unit tests |
| `make rules` | Alert expressions and behavior |
| `make e2e CNI=calico` | A real cluster on `kindnet`, `calico` or `cilium` |

With Podman, add `DOCKER=podman` and set `KIND_EXPERIMENTAL_PROVIDER=podman`.

## Pull requests

1. Follow [AGENTS.md](AGENTS.md); it applies to people too.
2. Give the pull request a [Conventional Commit](https://www.conventionalcommits.org/en/v1.0.0/) title. It becomes the changelog entry, so describe what users will notice.
3. Add a test for the behavior you change. A new setting also needs `values.yaml`, `values.schema.json` and, if the prober reads it, `internal/config`.

See [RELEASING.md](docs/RELEASING.md) for how versions are published.
