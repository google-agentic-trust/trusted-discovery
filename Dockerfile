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

# Multi-stage static build for Trusted-Discovery (Client CLI + ARD Registry + Trust Controller)
FROM golang:1.24-alpine AS builder

WORKDIR /workspace
COPY go.mod ./
COPY api/ ./api/
COPY pkg/ ./pkg/
COPY internal/ ./internal/
COPY cmd/ ./cmd/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/trusted-discovery ./cmd/trusted-discovery && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ard-registry ./cmd/ard-registry && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/trust-controller ./cmd/trust-controller

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/trusted-discovery /trusted-discovery
COPY --from=builder /out/ard-registry /ard-registry
COPY --from=builder /out/trust-controller /trust-controller
USER 65532:65532
EXPOSE 8080
ENV PORT=8080
ENTRYPOINT ["/ard-registry"]
