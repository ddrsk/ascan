package service

import (
	"ascan/internal/pipeline"
	"context"
	"net"
	"testing"
	"time"
)

func TestServiceTargetsExcludeUDPAndDuplicateTCP(t *testing.T) {
	got := tcpServiceTargets([]pipeline.PortResult{
		{Host: "127.0.0.1", Port: 53, Protocol: "udp"},
		{Host: "127.0.0.1", Port: 22},
		{Host: "127.0.0.1", Port: 22, Protocol: "tcp"},
	})
	if len(got) != 1 || got[0].Port != 22 {
		t.Fatalf("targets = %+v", got)
	}
}

func TestQuickProbeReadIsCancelable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := l.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = quickProbeContext(ctx, "127.0.0.1", l.Addr().(*net.TCPAddr).Port, 20*time.Second)
		close(done)
	}()
	select {
	case c := <-accepted:
		defer c.Close()
	case <-time.After(time.Second):
		t.Fatal("no loopback connection")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("banner read ignored cancellation")
	}
}
