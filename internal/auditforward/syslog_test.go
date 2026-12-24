package auditforward

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestForwardOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		r := bufio.NewReader(c)
		n, _ := r.ReadString(' ')
		size, _ := strconv.Atoi(strings.TrimSpace(n))
		buf := make([]byte, size)
		r.Read(buf)
		got <- string(buf)
	}()
	f, err := New("tcp://"+ln.Addr().String(), "", "securestor")
	if err != nil {
		t.Fatal(err)
	}
	f.Forward(map[string]string{"action": "DELETE /repositories/:id"})
	select {
	case msg := <-got:
		if !strings.HasPrefix(msg, "<85>1 ") || !strings.Contains(msg, `"action":"DELETE /repositories/:id"`) {
			t.Fatalf("unexpected message %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message received")
	}
}

func TestConfig(t *testing.T) {
	lookup := func(k, d string) string { return d }
	if f, err := FromEnv(lookup); f != nil || err != nil {
		t.Fatal("unset must mean off")
	}
	if _, err := New("http://x:1", "", "a"); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	var nilF *Forwarder
	nilF.Forward("x") // must not panic
}
