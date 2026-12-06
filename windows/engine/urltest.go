package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Lihaila/skylark/windows/core"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
)

const defaultTestURL = "https://www.gstatic.com/generate_204"

type probeItem struct {
	node     core.Node
	tag      string
	outbound map[string]any
}

func buildProbeConfig(items []probeItem, directDNS string) (string, error) {
	outbounds := make([]map[string]any, 0, len(items)+1)
	for _, item := range items {
		outbounds = append(outbounds, item.outbound)
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	dnsServer := strings.TrimSpace(directDNS)
	if dnsServer == "" {
		dnsServer = "1.1.1.1"
	}

	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "dns-direct", "server": dnsServer},
			},
			"final":    "dns-direct",
			"strategy": "ipv4_only",
		},
		"inbounds":  []map[string]any{},
		"outbounds": outbounds,
		"route": map[string]any{
			"final": "direct",
			// On Linux the GUI process does not hold CAP_NET_RAW (required for SO_BINDTODEVICE).
			"auto_detect_interface":   runtime.GOOS != "linux",
			"default_domain_resolver": "dns-direct",
		},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func startProbeBox(config string) (*box.Box, context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	opts, err := parse(ctx, config)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return nil, nil, nil, err
	}
	return instance, ctx, cancel, nil
}

// URLTestAll measures real end-to-end latency (generate_204) through each node using an in-process
// sing-box instance. Supports UDP protocols like Hysteria2 and TUIC without requiring TUN privileges.
func URLTestAll(nodes []core.Node, directDNS string, timeout time.Duration) (map[string]int, error) {
	results := make(map[string]int, len(nodes))
	if len(nodes) == 0 {
		return results, nil
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	valid := make([]probeItem, 0, len(nodes))
	for i, n := range nodes {
		var o map[string]any
		if err := json.Unmarshal([]byte(n.Outbound), &o); err != nil {
			results[n.ID] = -1
			continue
		}
		typ, _ := o["type"].(string)
		if typ == "" {
			results[n.ID] = -1
			continue
		}
		tag := fmt.Sprintf("n%d", i)
		o["tag"] = tag
		valid = append(valid, probeItem{node: n, tag: tag, outbound: o})
	}
	if len(valid) == 0 {
		return results, nil
	}

	cfg, err := buildProbeConfig(valid, directDNS)
	if err != nil {
		return nil, err
	}
	instance, rootCtx, cancel, err := startProbeBox(cfg)
	if err != nil && len(valid) > 1 {
		// One malformed node can cause sing-box to reject the combined config; keep the valid ones.
		kept := make([]probeItem, 0, len(valid))
		for _, item := range valid {
			singleCfg, cerr := buildProbeConfig([]probeItem{item}, directDNS)
			if cerr == nil && Check(singleCfg) == nil {
				kept = append(kept, item)
			} else {
				results[item.node.ID] = -1
			}
		}
		valid = kept
		if len(valid) == 0 {
			return results, nil
		}
		cfg, err = buildProbeConfig(valid, directDNS)
		if err != nil {
			return nil, err
		}
		instance, rootCtx, cancel, err = startProbeBox(cfg)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		done := make(chan struct{})
		go func() { _ = instance.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		cancel()
	}()

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, item := range valid {
		item := item
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ms := -1
			if outbound, ok := instance.Outbound().Outbound(item.tag); ok {
				ctx, c := context.WithTimeout(rootCtx, timeout)
				delay, uerr := urltest.URLTest(ctx, defaultTestURL, outbound)
				c()
				if uerr == nil && delay > 0 {
					ms = int(delay)
				}
			}
			mu.Lock()
			results[item.node.ID] = ms
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results, nil
}
