IMAGE ?= localhost/kube-netcheck:e2e
DOCKER ?= docker
CNI ?= kindnet

.PHONY: build test lint chart rules image e2e

build:
	CGO_ENABLED=0 go build -trimpath -o bin/kube-netcheck ./cmd/kube-netcheck

test:
	go test -race ./...

lint:
	golangci-lint run ./...

chart:
	helm lint --strict charts/kube-netcheck
	helm lint --strict charts/kube-netcheck -f test/rules/all.yaml
	helm unittest charts/kube-netcheck

rules:
	test/rules/run.sh

image:
	$(DOCKER) build -t $(IMAGE) .

e2e: image
	IMAGE=$(IMAGE) DOCKER=$(DOCKER) test/e2e/run.sh $(CNI)
