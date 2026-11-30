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

package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultMaxFetchBytes caps untrusted verification fetches at 2 MiB (AI Catalog §Safe Fetching).
	DefaultMaxFetchBytes = 2 * 1024 * 1024
	// DefaultFetchTimeout bounds verification HTTP requests.
	DefaultFetchTimeout = 10 * time.Second
)

// ValidateSafeFetchURL checks that a URL uses HTTPS and does not target a literal loopback,
// private RFC 1918, link-local, or cloud metadata IP address (AI Catalog v0.9.0 §Safe Fetching).
func ValidateSafeFetchURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("unsafe URL scheme %q in %q: only https is allowed for verification fetches", u.Scheme, rawURL)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing host in URL %q", rawURL)
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return nil, fmt.Errorf("disallowed loopback hostname %q", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := CheckSafeIP(addr); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// CheckSafeIP rejects loopback, private, link-local, multicast, unspecified, and cloud metadata IPs
// (127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fc00::/7, fe80::/10).
func CheckSafeIP(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return fmt.Errorf("SSRF guard: blocked non-public IP address %s", addr.String())
	}
	return nil
}

// NewSafeHTTPClient constructs an *http.Client that enforces AI Catalog v0.9.0 §Safe Fetching:
// - Restricts connections to public IPs via Dialer.Control (preventing DNS rebinding to 127.0.0.1 or 169.254.169.254)
// - Validates every redirect target URL and caps redirects at 3 hops
// - Enforces strict timeouts.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			return CheckSafeIP(addr)
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("SSRF guard: too many redirects")
			}
			_, err := ValidateSafeFetchURL(req.URL.String())
			return err
		},
	}
}

// SafeFetchBytes fetches an HTTPS URL using the SSRF-hardened client and enforces maxBytes ceiling.
func SafeFetchBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	if _, err := ValidateSafeFetchURL(rawURL); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFetchBytes
	}
	if client == nil {
		client = NewSafeHTTPClient(DefaultFetchTimeout)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d fetching %q", resp.StatusCode, rawURL)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response from %q exceeded size limit of %d bytes", rawURL, maxBytes)
	}
	return data, nil
}
