# Releasing

The binary, image and chart share one version.

1. Every push to `main` updates a release pull request with the next version and changelog. Its text can be edited before merging.
2. Merging it tags the release and publishes the signed image and chart to GHCR.

| Commit | Before 1.0 | From 1.0 |
|---|---|---|
| `fix:`, `deps:` | patch | patch |
| `feat:` | minor | minor |
| `feat!:` or `BREAKING CHANGE:` | minor | major |

Renaming a metric, label, alert or value is a breaking change.

If publishing fails, rerun the failed job: every step can be repeated.

## Verify a release

```sh
cosign verify ghcr.io/ahmz1833/kube-netcheck:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/ahmz1833/kube-netcheck/'
```

The same command verifies the chart at `ghcr.io/ahmz1833/charts/kube-netcheck:<version>`.
