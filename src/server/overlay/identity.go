package overlay

import (
	"context"
	"encoding/hex"
	"net"

	"github.com/pires/go-proxyproto"
)

type torConnectionContextKey struct{}
type i2pConnectionContextKey struct{}

func WithTorConnection(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, torConnectionContextKey{}, conn)
}

func WithI2PConnection(ctx context.Context) context.Context {
	return context.WithValue(ctx, i2pConnectionContextKey{}, true)
}

func IsI2PConnection(ctx context.Context) bool {
	isI2P, _ := ctx.Value(i2pConnectionContextKey{}).(bool)
	return isI2P
}

func TorCircuitIDFromContext(ctx context.Context) (string, bool) {
	conn, ok := ctx.Value(torConnectionContextKey{}).(*proxyproto.Conn)
	if !ok {
		return "", false
	}
	header := conn.ProxyHeader()
	if header == nil || header.TransportProtocol != proxyproto.TCPv6 {
		return "", false
	}
	address, ok := header.SourceAddr.(*net.TCPAddr)
	if !ok || address.IP.To4() != nil {
		return "", false
	}
	ip := address.IP.To16()
	if ip == nil {
		return "", false
	}
	return hex.EncodeToString(ip[12:]), true
}
