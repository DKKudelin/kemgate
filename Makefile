IMAGE ?= pq-tls:0.3.0
GO ?= go

.PHONY: build test test-client check lab doctor package benchmark browsers
build:
	docker build --build-arg BUILD_JOBS=2 -t $(IMAGE) .
test:
	python3 -m unittest discover -s tests -v
test-client:
	GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient test ./...
	GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient vet ./...
check: test test-client
	python3 tools/check_publication.py
lab:
	python3 tools/lab.py --image $(IMAGE) --report reports/lab.json
doctor:
	python3 pqtls.py doctor --client-image $(IMAGE)
package:
	python3 tools/package.py --image $(IMAGE) --output dist --include-image
bin/pqtls-loadclient: tools/loadclient/main.go tools/loadclient/go.mod .go-version
	mkdir -p bin
	CGO_ENABLED=0 GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient build -trimpath -o ../../$@ .
benchmark: bin/pqtls-loadclient
	python3 tools/experiments.py benchmark --image $(IMAGE)
browsers:
	python3 tools/experiments.py browsers --image $(IMAGE)
