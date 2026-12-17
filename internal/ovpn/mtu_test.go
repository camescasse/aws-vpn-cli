package ovpn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

type mtuTestTransport struct {
	PacketTransport
	proto    Proto
	firstErr error
	packet   []byte
}

func (tr *mtuTestTransport) Proto() Proto { return tr.proto }

func (tr *mtuTestTransport) ReadPacket(buf []byte) (int, error) {
	if tr.firstErr != nil {
		err := tr.firstErr
		tr.firstErr = nil
		return 0, &net.OpError{Op: "read", Net: tr.proto.Network(), Err: os.NewSyscallError("read", err)}
	}
	if tr.packet != nil {
		n := copy(buf, tr.packet)
		tr.packet = nil
		return n, nil
	}
	return 0, io.EOF
}

func (tr *mtuTestTransport) WritePacket([]byte) error {
	return &net.OpError{Op: "write", Net: tr.proto.Network(), Err: syscall.EMSGSIZE}
}

func TestUDPSizeWarningOnce(t *testing.T) {
	warnings := 0
	client, err := NewClient(ClientOptions{
		Config:     &Config{Proto: ProtoUDP},
		OnMTUError: func() { warnings++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewDataChannelKey(0, "AES-256-GCM", KeyMaterial{}, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	client.dataKeys[0] = key
	client.transport = &mtuTestTransport{proto: ProtoUDP}
	if err := client.SendIPPacket([]byte("test")); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("send error = %v", err)
	}
	if err := client.SendKeepalive(); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("keepalive error = %v", err)
	}
	if warnings != 1 || client.Stats().TxPackets != 0 || client.lastSendNs.Load() != 0 {
		t.Fatalf("got %d warnings, stats %+v", warnings, client.Stats())
	}
}

func TestTransportReadAfterSizeError(t *testing.T) {
	for _, tc := range []struct {
		proto        Proto
		err, wantErr error
	}{
		{ProtoUDP, syscall.EMSGSIZE, io.EOF},
		{ProtoUDP4, syscall.EMSGSIZE, io.EOF},
		{ProtoUDP6, syscall.EMSGSIZE, io.EOF},
		{ProtoTCP, syscall.EMSGSIZE, syscall.EMSGSIZE},
		{ProtoUDP, syscall.ECONNREFUSED, syscall.ECONNREFUSED},
	} {
		t.Run(string(tc.proto)+"/"+tc.err.Error(), func(t *testing.T) {
			warnings := 0
			client, err := NewClient(ClientOptions{
				Config:     &Config{Proto: tc.proto},
				OnMTUError: func() { warnings++ },
			})
			if err != nil {
				t.Fatal(err)
			}
			key, err := NewDataChannelKey(0, "AES-256-GCM", KeyMaterial{}, true, 1)
			if err != nil {
				t.Fatal(err)
			}
			client.established = true
			client.dataKeys[0] = key
			payload := []byte("next datagram")
			packet, err := key.Encrypt(nil, payload)
			if err != nil {
				t.Fatal(err)
			}
			tr := &mtuTestTransport{proto: tc.proto, firstErr: tc.err, packet: packet}
			client.readTransportLoop(context.Background(), tr)
			if !errors.Is(client.Err(), tc.wantErr) {
				t.Fatalf("transport stopped with %v, want %v", client.Err(), tc.wantErr)
			}
			if tc.wantErr == io.EOF {
				if warnings != 1 {
					t.Errorf("got %d MTU warnings, want 1", warnings)
				}
				select {
				case got := <-client.inboundPkts:
					if !bytes.Equal(got, payload) {
						t.Fatalf("received %q, want %q", got, payload)
					}
				default:
					t.Fatal("client lost the next datagram")
				}
			} else if client.Stats().RxPackets != 0 || warnings != 0 {
				t.Fatal("client continued after a fatal error")
			}
		})
	}
}
