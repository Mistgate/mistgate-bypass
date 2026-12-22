//go:build !windows

package dpi

import (
	"errors"
	"net"
)

// CanFake says whether this system can send the decoy of a "fake" spec.
const CanFake = false

// PendingFakes is how many buffers of decoys the kernel may still read from.
func PendingFakes() int { return 0 }

func sendFake(*net.TCPConn, Plan) error { return errors.ErrUnsupported }
