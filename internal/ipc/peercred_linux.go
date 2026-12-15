//go:build linux

package ipc

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func getPeerCred(conn net.Conn) PeerCred {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return PeerCred{}
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return PeerCred{}
	}

	var cred PeerCred
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			sockErr = err
			return
		}
		cred = PeerCred{
			UID:   int(ucred.Uid),
			GID:   int(ucred.Gid),
			PID:   int(ucred.Pid),
			Known: true,
		}
	})
	if ctrlErr != nil || sockErr != nil {
		return PeerCred{}
	}
	return cred
}
