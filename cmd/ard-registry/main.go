// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command ard-registry runs the standalone and federated Agentic Resource Discovery (ARD v0.91)
// and AI Catalog (v0.9.0) HTTP server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google-agentic-trust/trusted-discovery/api/v1alpha1"
	"github.com/google-agentic-trust/trusted-discovery/pkg/registry"
)

func main() {
	defaultListen := "127.0.0.1:8080"
	if port := os.Getenv("PORT"); port != "" && isContainerEnv() {
		defaultListen = ":" + port
	}
	var (
		listenAddr   = flag.String("listen", defaultListen, "Address to bind the HTTP server (must be 127.0.0.1/localhost on host)")
		manifestFile = flag.String("manifest", "", "Optional path to an initial ARD/AI-Catalog JSON manifest file to load")
		referralURL  = flag.String("referral-url", "", "Optional upstream ARD Registry /search referral URL")
		hostName     = flag.String("host-name", "Trusted-Discovery Registry", "Display name for catalog HostInfo")
	)
	flag.Parse()

	if (strings.HasPrefix(*listenAddr, "0.0.0.0:") || strings.HasPrefix(*listenAddr, ":")) && !isContainerEnv() {
		log.Fatalf("refusing to bind to wildcard address %q; specify an explicit loopback address such as 127.0.0.1:8080", *listenAddr)
	}

	var referrals []v1alpha1.RegistryReferral
	if *referralURL != "" {
		referrals = append(referrals, v1alpha1.RegistryReferral{
			Identifier:  "urn:air:registry.example.org:upstream-catalog:registry",
			DisplayName: "Trusted-Discovery Registry (Remote Partner)",
			Type:        v1alpha1.MediaTypeAIRegistry,
			URL:         *referralURL,
		})
	}

	var upstreamClient *http.Client
	if strings.HasPrefix(*referralURL, "http://127.0.0.1:") || strings.HasPrefix(*referralURL, "http://localhost:") {
		upstreamClient = &http.Client{Timeout: 5 * time.Second}
	}

	srv := registry.NewServer(registry.Config{
		HostInfo: v1alpha1.HostInfo{
			DisplayName: *hostName,
			Identifier:  "did:web:registry.example.org",
		},
		Referrals:          referrals,
		UpstreamHTTPClient: upstreamClient,
	})

	if *manifestFile != "" {
		if err := loadInitialManifest(context.Background(), srv, *manifestFile); err != nil {
			log.Fatalf("failed to load initial manifest: %v", err)
		}
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	fmt.Printf("\033[1;36m================================================================================\033[0m\n")
	fmt.Printf("\033[1;32m✓ %s\033[0m listening on \033[1;33mhttp://%s\033[0m\n", *hostName, *listenAddr)
	if *referralURL != "" {
		fmt.Printf("  \033[36m• Federated Upstream Referral :\033[0m %s\n", *referralURL)
	} else {
		fmt.Printf("  \033[36m• Federation Mode             :\033[0m Standalone / Upstream Target\n")
	}
	fmt.Printf("\033[1;36m================================================================================\033[0m\n")
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server exited: %v", err)
	}
}

func isContainerEnv() bool {
	for _, p := range []string{"/run/.containerenv", "/.dockerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func loadInitialManifest(ctx context.Context, srv *registry.Server, path string) error {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return err
	}
	var manifest v1alpha1.ArdManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("parse manifest JSON: %w", err)
	}
	for _, entry := range manifest.Entries {
		if err := srv.UpsertEntry(ctx, entry); err != nil {
			return fmt.Errorf("index entry %q: %w", entry.Identifier, err)
		}
	}
	return nil
}
