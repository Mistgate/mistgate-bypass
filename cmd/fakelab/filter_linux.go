package main

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// listen listens with a classic BPF filter that drops the packets of TCP segments whose IPv4 TTL is below minTTL.
// Accepted sockets inherit it.
func listen(addr string, minTTL int) (net.Listener, error) {
	lc := net.ListenConfig{}
	if minTTL > 0 {
		lc.Control = func(_, _ string, rc syscall.RawConn) error {
			// ld byte [net header + 8], the TTL; jge minTTL ? accept : drop.
			f := []unix.SockFilter{
				{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 0xfff00000 + 8}, // SKF_NET_OFF + 8
				{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, Jf: 1, K: uint32(minTTL)},
				{Code: unix.BPF_RET, K: 0xffffffff},
				{Code: unix.BPF_RET},
			}
			var ferr error
			if err := rc.Control(func(fd uintptr) {
				ferr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
			}); err != nil {
				return err
			}
			return ferr
		}
	}
	// "tcp4": the filter reads an IPv4 header.
	return lc.Listen(context.Background(), "tcp4", addr)
}
