// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestNetworkAddressFromBind(t *testing.T) {
	tests := []struct {
		name        string
		bind        string
		wantNetwork string
		wantAddress string
	}{
		{
			name:        "plain ip and port",
			bind:        "0.0.0.0:9000",
			wantNetwork: "tcp",
			wantAddress: "0.0.0.0:9000",
		},
		{
			name:        "hostname and port",
			bind:        "localhost:9000",
			wantNetwork: "tcp",
			wantAddress: "localhost:9000",
		},
		{
			name:        "tcp scheme",
			bind:        "tcp://127.0.0.1:9000",
			wantNetwork: "tcp",
			wantAddress: "127.0.0.1:9000",
		},
		{
			name:        "unix scheme",
			bind:        "unix:///run/coraza-spoa/coraza-spoa.sock",
			wantNetwork: "unix",
			wantAddress: "/run/coraza-spoa/coraza-spoa.sock",
		},
		{
			name:        "ipv6 and port",
			bind:        "[::1]:9000",
			wantNetwork: "tcp",
			wantAddress: "[::1]:9000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config{Bind: tt.bind}
			network, address := c.networkAddressFromBind()
			if network != tt.wantNetwork || address != tt.wantAddress {
				t.Errorf("networkAddressFromBind() = (%q, %q), want (%q, %q)",
					network, address, tt.wantNetwork, tt.wantAddress)
			}
		})
	}
}
