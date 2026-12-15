// Package daemon implements the privileged root VPN daemon that orchestrates
// internal/ovpn, internal/tun, internal/netcfg, internal/netmon, and internal/ipc.
package daemon

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
	"github.com/camescasse/aws-vpn-cli/internal/netcfg"
	"github.com/camescasse/aws-vpn-cli/internal/netmon"
	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/tun"
)

const daemonShutdownTimeout = 10 * time.Second

// Options configures a Daemon instance.
type Options struct {
	SocketPath   string
	SocketMode   os.FileMode
	SocketGroup  string
	AllowedUIDs  []int
	ReadOnlyOpen bool
	StatePath    string
	Logger       *slog.Logger

	// Optional injectable hooks for unit/integration tests (default to real implementations when nil):
	OpenTUN    func(name string, mtu int) (tun.Device, error)
	NetCfg     *netcfg.Manager
	NetMon     netmon.Monitor
	Dialer     func(ctx context.Context, ep ovpn.ResolvedEndpoint) (ovpn.PacketTransport, error)
	Resolver   ovpn.Resolver
	SAMLBindIP string // defaults to "127.0.0.1"
}

// Daemon coordinates startup crash recovery, OS power/network monitoring,
// VPN session orchestration, and the Unix-domain-socket IPC server.
type Daemon struct {
	ctrl   *Controller
	server *ipc.Server
	netCfg *netcfg.Manager
	netMon netmon.Monitor
	logger *slog.Logger
}

// New constructs a Daemon from opts without starting the IPC listener yet.
// Call Run to execute startup crash recovery and serve requests until ctx is canceled.
func New(opts Options) (*Daemon, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	netCfg := opts.NetCfg
	if netCfg == nil {
		netCfg = netcfg.NewManager(opts.StatePath)
	}

	netMon := opts.NetMon
	ownedNetMon := false
	if netMon == nil {
		m, err := netmon.New(netmon.Options{})
		if err != nil {
			logger.Warn("network/power monitor unavailable; continuing without sleep/wake or network-change automation", "err", err)
		} else {
			netMon = m
			ownedNetMon = true
		}
	}

	ctrl := newController(controllerConfig{
		openTUN:    opts.OpenTUN,
		netCfg:     netCfg,
		netMon:     netMon,
		dialer:     opts.Dialer,
		resolver:   opts.Resolver,
		samlBindIP: opts.SAMLBindIP,
		logger:     logger,
	})

	srv, err := ipc.NewServer(ipc.ServerOptions{
		SocketPath:   opts.SocketPath,
		SocketMode:   opts.SocketMode,
		SocketGroup:  opts.SocketGroup,
		AllowedUIDs:  opts.AllowedUIDs,
		ReadOnlyOpen: opts.ReadOnlyOpen,
		Handler:      ctrl,
	})
	if err != nil {
		if ownedNetMon && netMon != nil {
			_ = netMon.Close()
		}
		return nil, err
	}

	return &Daemon{
		ctrl:   ctrl,
		server: srv,
		netCfg: netCfg,
		netMon: netMon,
		logger: logger,
	}, nil
}

// SocketPath returns the configured Unix domain socket path for the IPC server.
func (d *Daemon) SocketPath() string {
	return d.server.SocketPath()
}

// Run reaps any orphaned network state left by a prior crash, starts the IPC
// server and system monitor watcher, and blocks until ctx is canceled. Upon
// cancellation it tears down any active tunnel, closes netmon, and shuts down
// the IPC server cleanly.
func (d *Daemon) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if d.netCfg != nil {
		reapCtx, reapCancel := context.WithTimeout(ctx, defaultNetCfgTimeout)
		if err := d.netCfg.Reap(reapCtx); err != nil {
			d.logger.Warn("startup crash recovery reap encountered errors", "err", err)
		}
		reapCancel()
	}

	if ctx.Err() != nil {
		if d.netMon != nil {
			_ = d.netMon.Close()
		}
		return nil
	}

	d.ctrl.Start()

	if err := d.server.Start(); err != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
		defer cancel()
		_ = d.ctrl.Close(shutdownCtx)
		if d.netMon != nil {
			_ = d.netMon.Close()
		}
		return err
	}

	d.logger.Info("aws-vpn-cli daemon listening", "socket", d.server.SocketPath())

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
	defer cancel()

	var errs []error
	if err := d.ctrl.Close(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	if d.netMon != nil {
		if err := d.netMon.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := d.server.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
