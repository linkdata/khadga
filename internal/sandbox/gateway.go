package sandbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/linkdata/khadga/internal/limits"
)

// StartGateway exposes a private socket for the Responses endpoint.
func StartGateway(ctx context.Context, host string, port int, token string) (*Relay, error) {
	return startGateway(ctx, host, port, token, modelPath)
}

// StartChatGateway exposes a private socket for the Chat Completions endpoint.
func StartChatGateway(ctx context.Context, host string, port int, token string) (*Relay, error) {
	return startGateway(ctx, host, port, token, chatPath)
}

// The host resolves the gateway once, verifies TLS for its configured name
// and adds the credential.
func startGateway(ctx context.Context, host string, port int, token, path string) (*Relay, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return nil, errors.New("invalid gateway credential")
	}
	address, err := gatewayAddress(ctx, host, port, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return nil, err
	}
	// The transport derives the certificate name from the HTTPS URL. Only
	// the TCP dial uses the selected numeric address.
	origin := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	return startSocket(ctx, relayTo(pinnedTransport("tcp", address), origin, path, token))
}

func gatewayAddress(ctx context.Context, host string, port int, lookup func(context.Context, string, string) ([]netip.Addr, error)) (string, error) {
	ip, _ := netip.ParseAddr(host)
	if host == "" || port < 1 || port > 65535 || strings.ContainsAny(host, "/\\@?#[]% \t\r\n") ||
		(strings.Contains(host, ":") && !ip.Is6()) {
		return "", errors.New("invalid gateway host or port")
	}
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
