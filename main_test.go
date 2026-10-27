package main

import (
	"net"
	"testing"
)

func TestCloseWithTCPResetRejectsNonTCPConnection(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	if err := closeWithTCPReset(server); err == nil {
		t.Fatal("closeWithTCPReset accepted a non-TCP connection")
	}
}
