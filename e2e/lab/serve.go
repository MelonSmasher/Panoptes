package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"syscall"
)

// services are what can be behind a port that a host opens later, by the name that the tests use.
var services = map[string]func(net.Conn){"redis": redis, "console": console}

// open has a host listen on one more port, for as long as it's there. If it does already, that's fine: a test
// can't know after the installation has lost what it knew.
func (h *host) open(ctx context.Context, port, as string) error {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("%q isn't a port", port)
	}
	serve := services[as]
	if serve == nil {
		return fmt.Errorf("there's nothing called %q to put on a port", as)
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", ":"+port)
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil
	}
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil {
					slog.Error("a port has closed", "port", port, "error", err)
				}
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				serve(conn)
			}()
		}
	}()
	return nil
}

// redis answers like a Redis server that anyone may use.
func redis(conn net.Conn) {
	const about = "# Server\r\nredis_version:8.0.3\r\nredis_mode:standalone\r\nos:Linux 6.12.0 x86_64\r\narch_bits:64\r\n"
	for lines := bufio.NewScanner(conn); lines.Scan(); {
		answer := "-ERR unknown command\r\n"
		if strings.EqualFold(strings.TrimSpace(lines.Text()), "INFO server") {
			answer = fmt.Sprintf("$%d\r\n%s\r\n", len(about), about)
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
	}
}

// console asks for a login, and waits for it.
func console(conn net.Conn) {
	if _, err := io.WriteString(conn, "Lab console\r\nlogin: "); err == nil {
		_, _ = io.Copy(io.Discard, conn)
	}
}
