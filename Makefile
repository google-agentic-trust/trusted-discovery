# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

GO ?= go

.PHONY: all build test demo demo-cli run-remote-server run-local-server run-step run-remote run-local demo-remote demo-local demo-step vet clean

all: vet test build

build:
	@mkdir -p bin
	$(GO) build -o bin/trusted-discovery ./cmd/trusted-discovery
	$(GO) build -o bin/ard-registry ./cmd/ard-registry
	$(GO) build -o bin/trust-controller ./cmd/trust-controller

test:
	$(GO) test -v ./...

vet:
	$(GO) vet ./...

STEP ?= all
POLICY ?= examples/demo/trust-policy.json

demo:
	@mkdir -p bin
	@$(GO) build -o bin/trust-controller ./cmd/trust-controller
	@./bin/trust-controller --demo --step=$(STEP) --policy=$(POLICY)

run-remote-server run-remote demo-remote:
	@printf "\033[1;33m$$ ./bin/ard-registry --listen 127.0.0.1:8082 --host-name \"Trusted-Discovery Registry (Remote Partner)\"\033[0m\n"
	@mkdir -p bin
	@$(GO) build -o bin/ard-registry ./cmd/ard-registry
	@./bin/ard-registry --listen 127.0.0.1:8082 --host-name "Trusted-Discovery Registry (Remote Partner)" --referral-url=""

run-local-server run-local demo-local:
	@printf "\033[1;33m$$ ./bin/ard-registry --listen 127.0.0.1:8081 --host-name \"Trusted-Discovery Registry (Local K8s Cluster)\" --referral-url=\"http://127.0.0.1:8082/search\"\033[0m\n"
	@mkdir -p bin
	@$(GO) build -o bin/ard-registry ./cmd/ard-registry
	@./bin/ard-registry --listen 127.0.0.1:8081 --host-name "Trusted-Discovery Registry (Local K8s Cluster)" --referral-url="http://127.0.0.1:8082/search"

run-step demo-step:
	@mkdir -p bin
	@$(GO) build -o bin/trust-controller ./cmd/trust-controller
	@./bin/trust-controller --demo --step=$(STEP) --local-url=http://127.0.0.1:8081 --remote-url=http://127.0.0.1:8082 --policy=$(POLICY)

clean:
	rm -rf bin/
