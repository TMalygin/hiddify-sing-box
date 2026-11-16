package option

import "reflect"

// SupportsVerifiedRealityPeer reports whether an ordinary decoded TCP response
// proves the numeric server endpoint for this raw VLESS/REALITY configuration.
func (o VLESSOutboundOptions) SupportsVerifiedRealityPeer() bool {
	tls := o.TLS
	if !o.ServerIsDomain() || tls == nil || !tls.Enabled || tls.ServerName == "" ||
		tls.UTLS == nil || !tls.UTLS.Enabled || tls.Reality == nil || !tls.Reality.Enabled {
		return false
	}
	// A detour, V2Ray transport or custom dialer can change what RemoteAddr
	// represents. Only attest the reviewed raw TCP/Reality configuration.
	allowedTLS := OutboundTLSOptions{
		Enabled: true, ServerName: tls.ServerName,
		UTLS:    &OutboundUTLSOptions{Enabled: true, Fingerprint: tls.UTLS.Fingerprint},
		Reality: &OutboundRealityOptions{Enabled: true, PublicKey: tls.Reality.PublicKey, ShortID: tls.Reality.ShortID, KeyShare: tls.Reality.KeyShare},
	}
	if o.Transport != nil || o.Multiplex != nil || (o.Encryption != "" && o.Encryption != "none") ||
		(o.Flow != "" && o.Flow != "xtls-rprx-vision") ||
		!reflect.DeepEqual(o.DialerOptions, DialerOptions{}) || !reflect.DeepEqual(*tls, allowedTLS) {
		return false
	}
	return true
}
