IMAGE ?= pq-tls:0.7.0
GO ?= go

.PHONY: build test test-client check runtime-check audit lab rotation-lab doctor package benchmark browsers pkcs11-build pilot-lab
build:
	docker build --build-arg BUILD_JOBS=2 -t $(IMAGE) .
test:
	python3 -m unittest discover -s tests -v
test-client:
	GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient test ./...
	GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient vet ./...
check: test test-client
	python3 tools/check_publication.py
runtime-check:
	python3 tools/runtime_check.py --image $(IMAGE)
audit:
	python3 tools/audit_image.py --image $(IMAGE) --fail-on HIGH,CRITICAL
lab:
	python3 tools/lab.py --image $(IMAGE) --report reports/lab.json
rotation-lab: bin/pqtls-healthcheck
	python3 tools/rotation_lab.py --image $(IMAGE)
doctor:
	python3 pqtls.py doctor --client-image $(IMAGE)
package:
	python3 tools/package.py --image $(IMAGE) --pkcs11-image $(IMAGE)-pkcs11 --output dist --include-image --include-pkcs11-image
bin/pqtls-loadclient: tools/loadclient/main.go tools/loadclient/go.mod .go-version
	mkdir -p bin
	CGO_ENABLED=0 GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient build -trimpath -o ../../$@ .
bin/pqtls-healthcheck: tools/loadclient/cmd/healthcheck/main.go tools/loadclient/go.mod .go-version
	mkdir -p bin
	CGO_ENABLED=0 GOMAXPROCS=2 GOTOOLCHAIN=local $(GO) -C tools/loadclient build -trimpath -o ../../$@ ./cmd/healthcheck
benchmark: bin/pqtls-loadclient
	python3 tools/experiments.py benchmark --image $(IMAGE)
browsers:
	python3 tools/experiments.py browsers --image $(IMAGE)
pkcs11-build: build
	docker build --target build --build-arg BUILD_JOBS=2 -t kemgate-openssl-build:0.7.0 .
	docker build -f integrations/pkcs11/Dockerfile --build-arg GATEWAY_IMAGE=$(IMAGE) --target fixture -t kemgate-pkcs11-fixture:0.7.0 .
	docker build -f integrations/pkcs11/Dockerfile --build-arg GATEWAY_IMAGE=$(IMAGE) --target runtime -t $(IMAGE)-pkcs11 .
pilot-lab: bin/pqtls-healthcheck
	python3 tools/pilot_lab.py --image $(IMAGE) --pkcs11-image $(IMAGE)-pkcs11
