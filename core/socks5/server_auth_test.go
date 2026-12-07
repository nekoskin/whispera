package socks5

import (
	"io"
	"net"
	"testing"
)

func TestHandshakeRejectsNoAuthWhenAuthRequired(t *testing.T) {
	srv := NewSOCKS5Server("127.0.0.1:0", nil)
	srv.SetAuthHandler(func(u, p string) bool {
		return u == "whisp" && p == "secret"
	})

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.handleHandshake(server)
	}()

	if _, err := client.Write([]byte{socks5Version, 1, socks5MethodNoAuth}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != socks5Version || reply[1] != socks5MethodNotAcceptable {
		t.Fatalf("reply = %x, want 05ff", reply)
	}
	if err := <-errCh; err == nil {
		t.Fatal("expected handshake error when NoAuth offered against required auth")
	}
}

func TestHandshakeAcceptsValidCredentialsAndRejectsWrong(t *testing.T) {
	srv := NewSOCKS5Server("127.0.0.1:0", nil)
	srv.SetAuthHandler(func(u, p string) bool {
		return u == "whisp" && p == "secret"
	})

	run := func(user, pass string) (byte, error) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.handleHandshake(server)
		}()

		if _, err := client.Write([]byte{socks5Version, 2, socks5MethodNoAuth, socks5MethodUsernamePass}); err != nil {
			t.Fatal(err)
		}
		method := make([]byte, 2)
		if _, err := io.ReadFull(client, method); err != nil {
			t.Fatal(err)
		}
		if method[1] != socks5MethodUsernamePass {
			t.Fatalf("selected method = %x, want 02", method[1])
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := client.Write(auth); err != nil {
			t.Fatal(err)
		}
		status := make([]byte, 2)
		if _, err := io.ReadFull(client, status); err != nil {
			t.Fatal(err)
		}
		return status[1], <-errCh
	}

	if status, err := run("whisp", "wrong"); status == 0x00 || err == nil {
		t.Fatalf("wrong password accepted: status=%x err=%v", status, err)
	}
	if status, err := run("whisp", "secret"); status != 0x00 || err != nil {
		t.Fatalf("valid password rejected: status=%x err=%v", status, err)
	}
}

func TestHandshakeAllowsNoAuthWhenHandlerUnset(t *testing.T) {
	srv := NewSOCKS5Server("127.0.0.1:0", nil)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.handleHandshake(server)
	}()

	if _, err := client.Write([]byte{socks5Version, 1, socks5MethodNoAuth}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != socks5MethodNoAuth {
		t.Fatalf("reply = %x, want 0500", reply)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
