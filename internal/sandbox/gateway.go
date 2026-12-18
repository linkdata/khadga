package sandbox

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/settings"
)

// StartGateway pins the private address once. Only the supervisor selects
// the scheme, protocol and optional bearer credential for the last hop.
func StartGateway(ctx context.Context, model settings.Model, token string, chat bool) (*Relay, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := model.CheckGateway(token); err != nil {
		return nil, err
	}
	address, err := gatewayAddress(ctx, model.Host, model.Port, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return nil, err
	}
	return startSocket(ctx, gatewayHandler(model, token, chat, pinnedTransport("tcp", address)))
}

func gatewayHandler(model settings.Model, token string, chat bool, transport http.RoundTripper) http.HandlerFunc {
	path := modelPath
	if chat {
		path = chatPath
	}
	// HTTPS authenticates the configured host. Only the dial uses the pinned IP.
	origin := model.Scheme + "://" + net.JoinHostPort(model.Host, strconv.Itoa(model.Port))
	return relayTo(transport, origin, path, token)
}

func gatewayAddress(ctx context.Context, host string, port int, lookup func(context.Context, string, string) ([]netip.Addr, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limits.Connection)
	defer cancel()
	addrs, err := lookup(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return "", errors.New("gateway lookup failed")
	}
	for _, addr := range addrs {
		if addr.Zone() != "" || !(addr.IsLoopback() || addr.IsPrivate()) {
			return "", errors.New("gateway must resolve only to private or loopback addresses")
		}
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), uint16(port)).String(), nil
}
