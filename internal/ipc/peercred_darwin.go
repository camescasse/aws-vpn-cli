//go:build darwin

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
		xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			sockErr = err
			return
		}
		gid := 0
		if xucred.Ngroups > 0 {
			gid = int(xucred.Groups[0])
		}
		pid, _ := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		cred = PeerCred{
			UID:   int(xucred.Uid),
			GID:   gid,
			PID:   pid,
			Known: true,
		}
	})
	if ctrlErr != nil || sockErr != nil {
		return PeerCred{}
	}
	return cred
}
