//go:build !linux

package main

import (
	"errors"
	"net"
)

func listen(addr string, minTTL int) (net.Listener, error) {
	if minTTL > 0 {
		return nil, errors.New("the TTL filter of the far side needs Linux")
	}
	return net.Listen("tcp", addr)
}
