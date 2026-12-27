package skylarp

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.SkylarpInboundOptions](registry, C.TypeSkylarp, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	logger log.ContextLogger
	server *skylarp.Server
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SkylarpInboundOptions) (adapter.Inbound, error) {
	listenHost := ""
	if options.Listen != nil {
		listenHost = options.Listen.Build(netip.IPv6Unspecified()).String()
	}
	listenAddr := net.JoinHostPort(listenHost, strconv.Itoa(int(options.ListenPort)))

	users := make(map[string]string, len(options.Users))
	for _, u := range options.Users {
		users[u.Name] = u.Password
	}

	cfg := skylarp.ServerConfig{
		Listen:           listenAddr,
		Password:         options.Password,
		Users:            users,
		FallbackAddr:     options.Fallback,
		AllowSNIFallback: options.AllowSNIFallback,
		FECEnabled:       true,
		HARQEnabled:      true,
		DownMbps:         options.DownMbps,
		MTU:              options.MTU,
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
	if options.IdleTimeout > 0 {
		cfg.IdleTimeout = time.Duration(options.IdleTimeout)
	}

	srv, err := skylarp.NewServer(cfg)
	if err != nil {
		return nil, err
	}
	return &Inbound{
		Adapter: inbound.NewAdapter(C.TypeSkylarp, tag),
		logger:  logger,
		server:  srv,
	}, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := h.server.Start(); err != nil {
		return err
	}
	h.logger.Info("skylarp inbound started at ", h.server.LocalAddr())
	scope.Add(h.server.Close)
	return nil
}
