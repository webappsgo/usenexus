package geoip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivateAddressClassificationAndFailOpen(t *testing.T) {
	for _, value := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "::1", "fe80::1", "fd00::1", "224.0.0.1", "ff02::1", "0.0.0.0"} {
		address := netip.MustParseAddr(value)
		if !IsPrivate(address) {
			t.Errorf("IsPrivate(%s) = false", address)
		}
	}
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if IsPrivate(netip.MustParseAddr(value)) {
			t.Errorf("IsPrivate(%s) = true", value)
		}
	}
	service := New(t.TempDir())
	blocked, _, err := service.Blocked(netip.MustParseAddr("192.168.1.2"), []string{"US"}, nil)
	if err != nil || blocked {
		t.Fatalf("private address block result = %v, %v", blocked, err)
	}
	blocked, _, err = service.Blocked(netip.MustParseAddr("8.8.8.8"), nil, nil)
	if err != nil || blocked {
		t.Fatalf("empty country policy result = %v, %v", blocked, err)
	}
	if _, err := service.Lookup(netip.Addr{}); err == nil {
		t.Fatal("invalid address lookup succeeded")
	}
	if _, err := service.Lookup(netip.MustParseAddr("8.8.8.8")); err == nil {
		t.Fatal("lookup succeeded without installed databases")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFreshnessMarker(t *testing.T) {
	service := New(t.TempDir())
	if fresh, err := service.Fresh(time.Now()); err == nil || fresh {
		t.Fatalf("missing marker freshness = %v, %v", fresh, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := writeUpdatedAt(service.Directory(), now); err != nil {
		t.Fatal(err)
	}
	if fresh, err := service.Fresh(now); err != nil || !fresh {
		t.Fatalf("recent marker freshness = %v, %v", fresh, err)
	}
	if err := writeUpdatedAt(service.Directory(), now.Add(-22*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if fresh, err := service.Fresh(now); err != nil || fresh {
		t.Fatalf("stale marker freshness = %v, %v", fresh, err)
	}
	if err := os.WriteFile(filepath.Join(service.Directory(), ".last_updated"), []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if fresh, err := service.Fresh(now); err == nil || fresh {
		t.Fatalf("invalid marker freshness = %v, %v", fresh, err)
	}
}

func TestCountryMatching(t *testing.T) {
	if !containsCountry([]string{"cn", " RU "}, "RU") {
		t.Fatal("country lookup did not match a normalized code")
	}
	if containsCountry([]string{"US", "CA"}, "GB") {
		t.Fatal("country lookup matched a code that was not configured")
	}
	if containsCountry(nil, "US") {
		t.Fatal("empty country list matched a country")
	}
}

func TestDownloadAndVerify(t *testing.T) {
	data := []byte("validated database payload")
	digest := sha256.Sum256(data)
	for _, testCase := range []struct {
		name           string
		checksumStatus int
		dataStatus     int
		checksum       string
		wantErr        bool
	}{
		{name: "valid", checksumStatus: http.StatusOK, dataStatus: http.StatusOK, checksum: hex.EncodeToString(digest[:])},
		{name: "checksum mismatch", checksumStatus: http.StatusOK, dataStatus: http.StatusOK, checksum: strings.Repeat("0", 64), wantErr: true},
		{name: "checksum unavailable", checksumStatus: http.StatusServiceUnavailable, dataStatus: http.StatusOK, checksum: hex.EncodeToString(digest[:]), wantErr: true},
		{name: "database unavailable", checksumStatus: http.StatusOK, dataStatus: http.StatusNotFound, checksum: hex.EncodeToString(digest[:]), wantErr: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasPrefix(r.URL.Path, "/checksum/"):
					w.WriteHeader(testCase.checksumStatus)
					_, _ = fmt.Fprintf(w, "%s  test.mmdb\n", testCase.checksum)
				case strings.HasPrefix(r.URL.Path, "/latest/"):
					w.WriteHeader(testCase.dataStatus)
					if testCase.dataStatus == http.StatusOK {
						_, _ = w.Write(data)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			staging := t.TempDir()
			service := New(t.TempDir())
			service.baseURL, service.client = server.URL, server.Client()
			err := service.downloadAndVerify(context.Background(), staging, "test.mmdb")
			if (err != nil) != testCase.wantErr {
				t.Fatalf("downloadAndVerify error = %v, wantErr %v", err, testCase.wantErr)
			}
			if !testCase.wantErr {
				got, err := os.ReadFile(filepath.Join(staging, "test.mmdb"))
				if err != nil || string(got) != string(data) {
					t.Fatalf("downloaded payload = %q, %v", got, err)
				}
			}
		})
	}
}

func TestDownloadAndVerifyRejectsMalformedChecksums(t *testing.T) {
	for _, checksum := range []string{"", strings.Repeat("g", 64)} {
		t.Run(checksum, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "%s  test.mmdb\n", checksum)
			}))
			defer server.Close()
			service := New(t.TempDir())
			service.baseURL, service.client = server.URL, server.Client()
			err := service.downloadAndVerify(context.Background(), t.TempDir(), "test.mmdb")
			if err == nil || !strings.Contains(err.Error(), "invalid GeoIP checksum") {
				t.Fatalf("malformed checksum error = %v", err)
			}
		})
	}
}

func TestDownloadAndVerifyHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	service := New(t.TempDir())
	service.baseURL = "http://127.0.0.1:1"
	err := service.downloadAndVerify(ctx, t.TempDir(), "test.mmdb")
	if err == nil || !strings.Contains(err.Error(), "download GeoIP checksum") {
		t.Fatalf("canceled checksum request error = %v", err)
	}
}

func TestLoadAndUpdateRejectInvalidDatabaseSet(t *testing.T) {
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, "usenexus-geoip-XXXXXX")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	service := New(filepath.Join(directory, "geoip"))
	if service.Available() {
		t.Fatal("new GeoIP service unexpectedly has databases")
	}
	if err := service.Load(); err == nil {
		t.Fatal("missing GeoIP databases loaded successfully")
	}
	data := []byte("not a MaxMind database")
	digest := sha256.Sum256(data)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/checksum/") {
			_, _ = fmt.Fprintf(w, "%s  database.mmdb\n", hex.EncodeToString(digest[:]))
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	service.baseURL, service.client = server.URL, server.Client()
	if err := service.Update(context.Background()); err == nil || !strings.Contains(err.Error(), "validate downloaded GeoIP databases") {
		t.Fatalf("invalid GeoIP database update error = %v", err)
	}
	if service.Available() {
		t.Fatal("invalid update made GeoIP service available")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFilterListenerRejectsBlockedPeerBeforeAcceptingAllowedPeer(t *testing.T) {
	first, firstPeer := net.Pipe()
	second, secondPeer := net.Pipe()
	listener := &queuedListener{connections: []net.Conn{
		remoteAddressConn{Conn: first, address: testAddress("198.51.100.1:1")},
		remoteAddressConn{Conn: second, address: testAddress("203.0.113.1:2")},
	}}
	allowed := listener.connections[1]
	var calls atomic.Int32
	filtered := NewFilterListener(listener, func(netip.Addr) bool { return calls.Add(1) == 1 })
	accepted, err := filtered.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := accepted.Close(); err != nil {
			t.Errorf("close accepted connection: %v", err)
		}
	}()
	defer func() {
		if err := firstPeer.Close(); err != nil {
			t.Errorf("close blocked peer: %v", err)
		}
	}()
	defer func() {
		if err := secondPeer.Close(); err != nil {
			t.Errorf("close allowed peer: %v", err)
		}
	}()
	if accepted != allowed || calls.Load() != 2 {
		t.Fatalf("accepted connection = %T; calls = %d", accepted, calls.Load())
	}
	if _, err := firstPeer.Write([]byte("closed")); err == nil {
		t.Fatal("blocked peer connection remained open")
	}
}

type queuedListener struct {
	connections []net.Conn
}

func (listener *queuedListener) Accept() (net.Conn, error) {
	if len(listener.connections) == 0 {
		return nil, io.EOF
	}
	connection := listener.connections[0]
	listener.connections = listener.connections[1:]
	return connection, nil
}

func (listener *queuedListener) Close() error   { return nil }
func (listener *queuedListener) Addr() net.Addr { return testAddress("127.0.0.1:1") }

type testAddress string

func (address testAddress) Network() string { return "tcp" }
func (address testAddress) String() string  { return string(address) }

type remoteAddressConn struct {
	net.Conn
	address net.Addr
}

func (connection remoteAddressConn) RemoteAddr() net.Addr { return connection.address }
