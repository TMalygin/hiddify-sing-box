package outbound

import (
	"crypto/sha256"
	"encoding/json"
	"runtime"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

type verifiedRealityProfile [sha256.Size]byte

func newVerifiedRealityProfile(kind string, raw any) *verifiedRealityProfile {
	if runtime.GOOS != "linux" || kind != C.TypeVLESS {
		return nil
	}
	opts, ok := raw.(*option.VLESSOutboundOptions)
	if !ok || opts == nil || !opts.SupportsVerifiedRealityPeer() {
		return nil
	}
	// The eligibility check also rejects internal, non-JSON dialer options.
	// Take the snapshot before the constructor runs and retain only its digest.
	b, err := json.Marshal(opts)
	if err != nil {
		return nil
	}
	proof := verifiedRealityProfile(sha256.Sum256(b))
	return &proof
}

// Called under the same write lock as the live outbound installation.
func (m *Manager) setVerifiedRealityProfile(tag string, proof *verifiedRealityProfile) {
	if proof == nil {
		delete(m.realityProfiles, tag)
		return
	}
	if m.realityProfiles == nil {
		m.realityProfiles = make(map[string]verifiedRealityProfile)
	}
	m.realityProfiles[tag] = *proof
}

// MatchesVerifiedRealityOutbound ties a desktop Linux peer watch to the exact
// currently installed outbound and its constructor options, including after a
// partial hot reload. A tag by itself can be reused by an unrelated profile.
func (m *Manager) MatchesVerifiedRealityOutbound(live adapter.Outbound, expected option.VLESSOutboundOptions) bool {
	if live == nil || live.Type() != C.TypeVLESS {
		return false
	}
	proof := newVerifiedRealityProfile(C.TypeVLESS, &expected)
	if proof == nil {
		return false
	}
	tag := live.Tag()
	m.access.RLock()
	defer m.access.RUnlock()
	installed, ok := m.realityProfiles[tag]
	return ok && m.outboundByTag[tag] == live && installed == *proof
}
