// SPDX-License-Identifier: Apache-2.0

package analytics

import (
	"context"
	"net"
	"testing"
	"time"
)

// T-1205: a node that actually connects and ships lines must count as heard;
// a node that never connected must not.
func TestHeardFromTracksRealConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ing := &Ingest{}
	if ing.HeardFrom("127.0.0.1", 0) {
		t.Fatal("nothing connected yet, HeardFrom must be false")
	}
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ing.wg.Add(1)
	done := make(chan struct{})
	go func() { ing.handleConn(context.Background(), srv); close(done) }()

	waitFor(t, func() bool { return ing.HeardFrom("127.0.0.1", 0) }, "open connection")
	if ing.HeardFrom("10.8.0.3", 0) {
		t.Error("an address that never connected must not count as heard")
	}
	if _, err := client.Write([]byte("not json\n")); err != nil {
		t.Fatal(err)
	}
	client.Close()
	<-done
	// Connection closed, but a line arrived within the window.
	if !ing.HeardFrom("127.0.0.1", 0) {
		t.Error("a line received just now must keep the node heard after close")
	}
	if ing.heard.open["127.0.0.1"] != 0 {
		t.Errorf("open count leaked: %v", ing.heard.open)
	}
}

func TestHeardFromWindowAndServerID(t *testing.T) {
	ing := &Ingest{}
	old := time.Now().Add(-HeardWindow - time.Minute)
	ing.heard.noteIP(net.ParseIP("10.231.19.2"), old)
	ing.heard.noteServer(7, old)
	if ing.HeardFrom("10.231.19.2", 7) {
		t.Error("data older than HeardWindow must not count")
	}
	ing.heard.noteServer(7, time.Now())
	if !ing.HeardFrom("", 7) || !ing.HeardFrom("edge.example.com", 7) {
		t.Error("recent line attributed to server 7 must count regardless of admin host")
	}
	if ing.HeardFrom("", 8) {
		t.Error("server 8 sent nothing")
	}
	ing.heard.noteIP(net.ParseIP("::ffff:10.231.19.2"), time.Now())
	if !ing.HeardFrom("10.231.19.2", 0) {
		t.Error("IPv4-mapped source must match the plain IPv4 admin address")
	}
}

func TestHeardFromIsBounded(t *testing.T) {
	var h heardFrom
	now := time.Now()
	for n := 0; n < heardMaxEntries+50; n++ {
		h.noteIP(net.IPv4(10, byte(n>>16), byte(n>>8), byte(n)), now)
	}
	if len(h.byIP) > heardMaxEntries {
		t.Errorf("byIP grew to %d, cap %d", len(h.byIP), heardMaxEntries)
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestUncountedConnCannotDecrementAnother(t *testing.T) {
	var h heardFrom
	for n := 0; n < heardMaxEntries; n++ {
		h.connOpened(net.IPv4(10, byte(n>>16), byte(n>>8), byte(n)))
	}
	newIP := net.ParseIP("192.0.2.1")
	if h.connOpened(newIP) {
		t.Fatal("full map must refuse a new address")
	}
	if len(h.open) > heardMaxEntries {
		t.Errorf("open grew to %d", len(h.open))
	}
}
