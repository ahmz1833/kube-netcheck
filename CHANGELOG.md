# Changelog

## [0.3.0](https://github.com/ahmz1833/kube-netcheck/compare/v0.2.0...v0.3.0) (2027-01-01)


### Features

* **alerts:** compare pod failures with successful node probes ([bd20f51](https://github.com/ahmz1833/kube-netcheck/commit/bd20f51cd49fb94edeefb1b604843e2e0f0eb826))
* **alerts:** compare pod failures with successful node probes ([3a010b7](https://github.com/ahmz1833/kube-netcheck/commit/3a010b797debe357cbb9931085531abf226cabdd))


### Fixes

* **alerts:** suppress pod path warnings during mesh outages ([9278f45](https://github.com/ahmz1833/kube-netcheck/commit/9278f4553a0001c68f051b1cf12f7441fe419314))
* **chart:** accept reused values without podPathDown ([82de0e4](https://github.com/ahmz1833/kube-netcheck/commit/82de0e4de4285979cd6c2c37301ababb1ada31b6))

## [0.2.0](https://github.com/ahmz1833/kube-netcheck/compare/v0.1.0...v0.2.0) (2026-12-25)


### Features

* **chart:** make mesh alerts quieter and more precise ([c5523d9](https://github.com/ahmz1833/kube-netcheck/commit/c5523d95cbcb2f365e120498ca1dd96ff7fa27d7))
* **chart:** report a mesh-wide outage as one alert ([a81cf13](https://github.com/ahmz1833/kube-netcheck/commit/a81cf13658beb0e15fb1705e0f28df81b8978ab1))


### Fixes

* **chart:** stop latency alerts on lossy links and new pairs ([233a08f](https://github.com/ahmz1833/kube-netcheck/commit/233a08fac082a2b900335b21f230478fd1cf4fa8))

## 0.1.0 (2026-12-25)


### Features

* add the Helm chart and alert rules ([105ec1a](https://github.com/ahmz1833/kube-netcheck/commit/105ec1a2ba079b78dc572acc6da05a04a9447195))
* add the prober ([b70c7b4](https://github.com/ahmz1833/kube-netcheck/commit/b70c7b484d6c508e5296123accb71fdd0fae8817))


### Fixes

* **bandwidth:** keep tests exclusive and limited to peers ([5af39c9](https://github.com/ahmz1833/kube-netcheck/commit/5af39c9e6aa7cd768e8bc8ea5b29cc1208f67431))
* **endpoints:** check every redirect hop and drop guessed IP versions ([48d7f04](https://github.com/ahmz1833/kube-netcheck/commit/48d7f0438455caf62efb1e7f16653e5ec5ef108e))
* **mesh:** report IPv6 packet-too-big and stop probes on shutdown ([719f1a0](https://github.com/ahmz1833/kube-netcheck/commit/719f1a0055b00a2ae4d81cad919bab9471cf39e1))
* **reputation:** retry failed checks at the next IP lookup ([78f2c11](https://github.com/ahmz1833/kube-netcheck/commit/78f2c11cfbb5c2e41ce6f0d30190f757d95e449c))
* require patched Go and x/net releases ([d4e9e36](https://github.com/ahmz1833/kube-netcheck/commit/d4e9e36a2ffe78ec704deadf7b33902883485fe8))
