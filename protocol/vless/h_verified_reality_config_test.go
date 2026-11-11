//go:build linux && !android && with_utls

package vless

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

type hRealityProfileMatcher interface {
	MatchesVerifiedRealityOutbound(live adapter.Outbound, expected option.VLESSOutboundOptions) bool
}

// A legitimate registry decorator carries only the outbound's normal interface.
type hRegisteredPeer struct{ adapter.Outbound }

func hCopyVerifiedOptions(o option.VLESSOutboundOptions) option.VLESSOutboundOptions {
	tls := *o.TLS
	utls, reality := *tls.UTLS, *tls.Reality
	tls.UTLS, tls.Reality = &utls, &reality
	o.TLS = &tls
	return o
}

func TestH_VerifiedRealityInstalledConfiguration(t *testing.T) {
	f := hNewPeerFixture(t, "", false)
	r := outbound.NewRegistry()
	outbound.Register(r, "vless", func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.VLESSOutboundOptions) (adapter.Outbound, error) {
		leaf, err := NewOutbound(ctx, router, logger, tag, opts)
		if err != nil {
			return nil, err
		}
		return &hRegisteredPeer{leaf}, nil
	})
	m := outbound.NewManager(r, nil, "")
	opts := hCopyVerifiedOptions(f.options)
	create := func(o *option.VLESSOutboundOptions) error {
		return m.Create(f.ctx, nil, log.NewNOPFactory().Logger(), "same-tag", "vless", o)
	}
	require.NoError(t, create(&opts))
	live, ok := m.Outbound("same-tag")
	require.True(t, ok)
	matcher, ok := any(m).(hRealityProfileMatcher)
	require.True(t, ok, "the manager must attest the installed object and the immutable VLESS configuration together")
	matches := matcher.MatchesVerifiedRealityOutbound
	require.True(t, matches(live, f.options))
	require.False(t, matches(f.outbound(t, f.options), f.options), "another instance has identical tag and options")
	require.False(t, matches(nil, f.options))

	for name, change := range map[string]func(*option.VLESSOutboundOptions){
		"domain":               func(o *option.VLESSOutboundOptions) { o.Server = "other.peer.invalid" },
		"port":                 func(o *option.VLESSOutboundOptions) { o.ServerPort++ },
		"uuid":                 func(o *option.VLESSOutboundOptions) { o.UUID = "00000000-0000-4000-8000-000000000001" },
		"sni":                  func(o *option.VLESSOutboundOptions) { o.TLS.ServerName = "other.cover.invalid" },
		"public key":           func(o *option.VLESSOutboundOptions) { o.TLS.Reality.PublicKey = "different" },
		"short id":             func(o *option.VLESSOutboundOptions) { o.TLS.Reality.ShortID = "aabb" },
		"flow":                 func(o *option.VLESSOutboundOptions) { o.Flow = "xtls-rprx-vision" },
		"fingerprint":          func(o *option.VLESSOutboundOptions) { o.TLS.UTLS.Fingerprint = "firefox" },
		"key share":            func(o *option.VLESSOutboundOptions) { o.TLS.Reality.KeyShare = "hybrid" },
		"packet encoding":      func(o *option.VLESSOutboundOptions) { v := "xudp"; o.PacketEncoding = &v },
		"transport":            func(o *option.VLESSOutboundOptions) { o.Transport = &option.V2RayTransportOptions{Type: "ws"} },
		"detour":               func(o *option.VLESSOutboundOptions) { o.DialerOptions.Detour = "elsewhere" },
		"internal dialer flag": func(o *option.VLESSOutboundOptions) { o.DialerOptions.TCPKeepAliveSystemDefaults = true },
	} {
		t.Run(name, func(t *testing.T) {
			other := hCopyVerifiedOptions(f.options)
			change(&other)
			require.False(t, matches(live, other))
		})
	}

	// Mutating the original parse tree cannot rewrite the attested configuration.
	opts.TLS.Reality.ShortID = "1234"
	require.False(t, matches(live, opts))
	require.True(t, matches(live, f.options))
	require.Error(t, create(&opts), "duplicate non-running tag")
	require.False(t, matches(live, opts))
	require.True(t, matches(live, f.options))
	require.NoError(t, m.RemoveForReload("same-tag"))
	require.False(t, matches(live, f.options))
	require.NoError(t, create(&opts))
	replacement, ok := m.Outbound("same-tag")
	require.True(t, ok)
	require.True(t, matches(replacement, opts))
	require.False(t, matches(replacement, f.options))
	require.False(t, matches(live, f.options))
	require.False(t, matches(live, opts))
}
