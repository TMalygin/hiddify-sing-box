//go:build with_utls

package vless

import (
	"runtime"
	"testing"

	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// Desktop Linux replays an ordinary earlier connection when the isolated app
// launcher starts. Consumers on other platforms must explicitly subscribe.
func TestH_VerifiedRealityPeerPlatformScope(t *testing.T) {
	fixture := hNewPeerFixture(t, "", false)
	out := fixture.outbound(t, fixture.options)
	eager := runtime.GOOS == "linux"
	exchange := func(wrapped bool) {
		t.Helper()
		conn, err := hPeerDial(out)
		require.NoError(t, err)
		defer conn.Close()
		_, counters := N.UnwrapCountReader(conn, nil)
		if (len(counters) > 0) != wrapped {
			t.Errorf("%s: ordinary TCP received a peer reader wrapper = %v, want %v", runtime.GOOS, len(counters) > 0, wrapped)
		}
		hPeerWrite(t, conn)
		hPeerRead(t, conn, false)
	}

	exchange(eager)
	watch, cancel := hWatch(t, out, true)
	if eager {
		hReceivePeer(t, watch, fixture.address)
	} else {
		hNoPeer(t, watch)
	}
	second, cancelSecond := hWatch(t, out, false)
	cancel()
	exchange(true)
	hReceivePeer(t, second, fixture.address)
	cancelSecond()

	exchange(eager)
	newWatch, _ := hWatch(t, out, true)
	if eager {
		hReceivePeer(t, newWatch, fixture.address)
	} else {
		hNoPeer(t, newWatch)
	}
}
