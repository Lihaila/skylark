package skylarp

import (
	"context"
	"net"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SkylarpOutboundOptions](registry, C.TypeSkylarp, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *skylarp.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SkylarpOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}

	cfg := skylarp.DefaultClientConfig()
	cfg.Server = options.ServerOptions.Build().String()
	cfg.ServerPorts = []string(options.ServerPorts)
	cfg.Also = []string(options.Also)
	cfg.UserID = options.UserID
	cfg.Password = options.Password
	if options.Look != "" {
		cfg.Look = options.Look
	}
	if options.SNI != "" {
		cfg.SNI = options.SNI
	}
	if options.Paths > 0 {
		cfg.Paths = options.Paths
	}
	if options.FEC != nil {
		if options.FEC.Enabled != nil {
			cfg.FECEnabled = *options.FEC.Enabled
		}
		if options.FEC.Gen > 0 {
			cfg.FECGen = options.FEC.Gen
		}
		if options.FEC.Min > 0 {
			cfg.FECMin = options.FEC.Min
		}
		if options.FEC.Target > 0 {
			cfg.FECTarget = options.FEC.Target
		}
		if options.FEC.HARQ != nil {
			cfg.HARQEnabled = *options.FEC.HARQ
		}
	}
	if options.PQ != nil {
		cfg.PQEnabled = *options.PQ
	}
	if options.Calibrate != nil {
		cfg.Calibrate = *options.Calibrate
	}
	if options.MTU > 0 {
		cfg.MTU = options.MTU
	}
	cfg.UpMbps = options.UpMbps
	cfg.DownMbps = options.DownMbps
	if options.IdleTimeout > 0 {
		cfg.IdleTimeout = time.Duration(options.IdleTimeout)
	}

	// Route all multipath UDP sockets through sing-box's platform dialer
	// (automatically applies Android VpnService.protect, iOS interface binding, routing marks, DNS).
	cfg.ListenPacket = func(lctx context.Context, serverAddr string) (net.PacketConn, error) {
		return outboundDialer.ListenPacket(lctx, M.ParseSocksaddr(serverAddr))
	}

	client, err := skylarp.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	networkList := options.Network.Build()
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeSkylarp, tag, networkList, options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.client.Close)
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialContext(ctx, "tcp", destination.String())
	case N.NetworkUDP:
		conn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.ListenPacket(ctx)
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	// Seamless multipath socket migration when Wi-Fi <-> 5G changes!
	_ = h.client.Migrate(ctx)
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.client.SetKeepIdleConnections(keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.client.CloseIdleConnections()
}
