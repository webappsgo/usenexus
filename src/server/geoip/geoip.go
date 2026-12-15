package geoip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	updateBaseURL  = "https://github.com/sapics/ip-location-db/releases/download"
	staleAfter     = 21 * 24 * time.Hour
	maxDatabaseLen = 1 << 30
)

type databaseAsset struct {
	name string
}

var databaseAssets = []databaseAsset{
	{name: "iptoasn-asn.mmdb"},
	{name: "iptoasn-country.mmdb"},
	{name: "dbip-city-ipv4.mmdb"},
	{name: "dbip-city-ipv6.mmdb"},
}

type Service struct {
	directory string
	baseURL   string
	client    *http.Client
	mu        sync.RWMutex
	databases *databaseSet
}

type databaseSet struct {
	asn     *maxminddb.Reader
	country *maxminddb.Reader
	city4   *maxminddb.Reader
	city6   *maxminddb.Reader
}

type Record struct {
	CountryCode string  `json:"country_code,omitempty"`
	ASN         uint    `json:"asn,omitempty"`
	ASOrg       string  `json:"as_organization,omitempty"`
	City        string  `json:"city,omitempty"`
	State1      string  `json:"state1,omitempty"`
	State2      string  `json:"state2,omitempty"`
	Postcode    string  `json:"postcode,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	Timezone    string  `json:"timezone,omitempty"`
}

type asnRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	CountryCode string `maxminddb:"country_code"`
}

type cityRecord struct {
	City      string  `maxminddb:"city"`
	Country   string  `maxminddb:"country_code"`
	State1    string  `maxminddb:"state1"`
	State2    string  `maxminddb:"state2"`
	Postcode  string  `maxminddb:"postcode"`
	Latitude  float64 `maxminddb:"latitude"`
	Longitude float64 `maxminddb:"longitude"`
	Timezone  string  `maxminddb:"timezone"`
}

func New(directory string) *Service {
	return &Service{
		directory: directory,
		baseURL:   updateBaseURL,
		client:    &http.Client{Timeout: 2 * time.Minute},
	}
}

func (s *Service) Directory() string { return s.directory }

func (s *Service) Available() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.databases != nil
}

func (s *Service) Load() error {
	databases, err := openDatabaseSet(s.directory)
	if err != nil {
		return err
	}
	s.mu.Lock()
	previous := s.databases
	s.databases = databases
	s.mu.Unlock()
	_ = closeDatabaseSet(previous)
	return nil
}

func (s *Service) Update(ctx context.Context) error {
	if err := os.MkdirAll(s.directory, 0o700); err != nil {
		return fmt.Errorf("create GeoIP data directory: %w", err)
	}
	staging, err := os.MkdirTemp(s.directory, ".update-")
	if err != nil {
		return fmt.Errorf("create GeoIP staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(staging) }()
	for _, asset := range databaseAssets {
		if err := s.downloadAndVerify(ctx, staging, asset.name); err != nil {
			return err
		}
	}
	staged, err := openDatabaseSet(staging)
	if err != nil {
		return fmt.Errorf("validate downloaded GeoIP databases: %w", err)
	}
	_ = closeDatabaseSet(staged)
	for _, asset := range databaseAssets {
		if err := os.Rename(filepath.Join(staging, asset.name), filepath.Join(s.directory, asset.name)); err != nil {
			return fmt.Errorf("install GeoIP database %s: %w", asset.name, err)
		}
	}
	databases, err := openDatabaseSet(s.directory)
	if err != nil {
		return fmt.Errorf("open updated GeoIP databases: %w", err)
	}
	s.mu.Lock()
	previous := s.databases
	s.databases = databases
	s.mu.Unlock()
	_ = closeDatabaseSet(previous)
	if err := writeUpdatedAt(s.directory, time.Now().UTC()); err != nil {
		return fmt.Errorf("record GeoIP update time: %w", err)
	}
	return nil
}

func (s *Service) Lookup(address netip.Addr) (Record, error) {
	if !address.IsValid() {
		return Record{}, errors.New("invalid IP address")
	}
	address = address.Unmap()
	if IsPrivate(address) {
		return Record{}, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.databases == nil {
		return Record{}, errors.New("GeoIP databases are unavailable")
	}
	var result Record
	var country countryRecord
	if err := s.databases.country.Lookup(address).Decode(&country); err != nil {
		return Record{}, fmt.Errorf("lookup GeoIP country: %w", err)
	}
	result.CountryCode = strings.ToUpper(country.Country.ISOCode)
	if result.CountryCode == "" {
		result.CountryCode = strings.ToUpper(country.CountryCode)
	}
	var asn asnRecord
	if err := s.databases.asn.Lookup(address).Decode(&asn); err == nil {
		result.ASN, result.ASOrg = asn.Number, asn.Organization
	}
	city := s.databases.city4
	if address.Is6() {
		city = s.databases.city6
	}
	var cityData cityRecord
	if err := city.Lookup(address).Decode(&cityData); err == nil {
		result.City = cityData.City
		result.State1 = cityData.State1
		result.State2 = cityData.State2
		result.Postcode = cityData.Postcode
		result.Latitude = cityData.Latitude
		result.Longitude = cityData.Longitude
		result.Timezone = cityData.Timezone
		if result.CountryCode == "" {
			result.CountryCode = strings.ToUpper(cityData.Country)
		}
	}
	return result, nil
}

func (s *Service) Blocked(address netip.Addr, deny, allow []string) (bool, Record, error) {
	if IsPrivate(address) || (len(deny) == 0 && len(allow) == 0) {
		return false, Record{}, nil
	}
	record, err := s.Lookup(address)
	if err != nil {
		return false, Record{}, err
	}
	code := strings.ToUpper(record.CountryCode)
	if code == "" {
		return false, record, nil
	}
	if len(allow) > 0 {
		return !containsCountry(allow, code), record, nil
	}
	return containsCountry(deny, code), record, nil
}

func (s *Service) Fresh(now time.Time) (bool, error) {
	data, err := os.ReadFile(filepath.Join(s.directory, ".last_updated"))
	if err != nil {
		return false, err
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return false, fmt.Errorf("parse GeoIP update time: %w", err)
	}
	return now.Sub(updated) <= staleAfter, nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	databases := s.databases
	s.databases = nil
	s.mu.Unlock()
	return closeDatabaseSet(databases)
}

func IsPrivate(address netip.Addr) bool {
	return !address.IsValid() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast()
}

func (s *Service) downloadAndVerify(ctx context.Context, staging, name string) (resultErr error) {
	dataURL := s.baseURL + "/latest/" + name
	checksumURL := s.baseURL + "/checksum/" + name + ".sha256"
	checksumRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return fmt.Errorf("create GeoIP checksum request: %w", err)
	}
	checksumRequest.Header.Set("User-Agent", "usenexus GeoIP updater")
	checksumResponse, err := s.client.Do(checksumRequest)
	if err != nil {
		return fmt.Errorf("download GeoIP checksum %s: %w", name, err)
	}
	checksumBytes, readErr := io.ReadAll(io.LimitReader(checksumResponse.Body, 4096))
	checksumCloseErr := checksumResponse.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read GeoIP checksum %s: %w", name, readErr)
	}
	if checksumCloseErr != nil {
		return fmt.Errorf("close GeoIP checksum response %s: %w", name, checksumCloseErr)
	}
	if checksumResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("download GeoIP checksum %s: status %d", name, checksumResponse.StatusCode)
	}
	fields := strings.Fields(string(checksumBytes))
	if len(fields) == 0 || len(fields[0]) != sha256.Size*2 {
		return fmt.Errorf("invalid GeoIP checksum for %s", name)
	}
	want, err := hex.DecodeString(fields[0])
	if err != nil {
		return fmt.Errorf("invalid GeoIP checksum for %s: %w", name, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, dataURL, nil)
	if err != nil {
		return fmt.Errorf("create GeoIP download request: %w", err)
	}
	request.Header.Set("User-Agent", "usenexus GeoIP updater")
	response, err := s.client.Do(request)
	if err != nil {
		return fmt.Errorf("download GeoIP database %s: %w", name, err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close GeoIP database response %s: %w", name, err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download GeoIP database %s: status %d", name, response.StatusCode)
	}
	file, err := os.OpenFile(filepath.Join(staging, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create staged GeoIP database %s: %w", name, err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hasher), io.LimitReader(response.Body, maxDatabaseLen+1))
	closeErr := file.Close()
	if copyErr != nil {
		return fmt.Errorf("write staged GeoIP database %s: %w", name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close staged GeoIP database %s: %w", name, closeErr)
	}
	if written == 0 || written > maxDatabaseLen {
		return fmt.Errorf("GeoIP database %s has invalid size %d", name, written)
	}
	if !equalBytes(hasher.Sum(nil), want) {
		return fmt.Errorf("GeoIP database checksum mismatch for %s", name)
	}
	return nil
}

func openDatabaseSet(directory string) (*databaseSet, error) {
	opened := make([]*maxminddb.Reader, 0, len(databaseAssets))
	open := func(name string) (*maxminddb.Reader, error) {
		reader, err := maxminddb.Open(filepath.Join(directory, name))
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		if err := reader.Verify(); err != nil {
			_ = reader.Close()
			return nil, fmt.Errorf("verify %s: %w", name, err)
		}
		opened = append(opened, reader)
		return reader, nil
	}
	set := &databaseSet{}
	var err error
	if set.asn, err = open("iptoasn-asn.mmdb"); err != nil {
		return nil, errors.Join(err, closeReaders(opened))
	}
	if set.country, err = open("iptoasn-country.mmdb"); err != nil {
		return nil, errors.Join(err, closeReaders(opened))
	}
	if set.city4, err = open("dbip-city-ipv4.mmdb"); err != nil {
		return nil, errors.Join(err, closeReaders(opened))
	}
	if set.city6, err = open("dbip-city-ipv6.mmdb"); err != nil {
		return nil, errors.Join(err, closeReaders(opened))
	}
	return set, nil
}

func closeDatabaseSet(set *databaseSet) error {
	if set == nil {
		return nil
	}
	return closeReaders([]*maxminddb.Reader{set.asn, set.country, set.city4, set.city6})
}

func closeReaders(readers []*maxminddb.Reader) error {
	var failures []error
	for _, reader := range readers {
		if reader != nil {
			if err := reader.Close(); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func writeUpdatedAt(directory string, at time.Time) (resultErr error) {
	file, err := os.CreateTemp(directory, ".last-updated-")
	if err != nil {
		return err
	}
	path := file.Name()
	defer func() {
		if file != nil {
			if err := file.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close GeoIP timestamp: %w", err))
			}
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove GeoIP timestamp temporary file: %w", err))
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.WriteString(at.Format(time.RFC3339) + "\n"); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	file = nil
	return os.Rename(path, filepath.Join(directory, ".last_updated"))
}

func containsCountry(countries []string, code string) bool {
	for _, country := range countries {
		if strings.EqualFold(strings.TrimSpace(country), code) {
			return true
		}
	}
	return false
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

type FilterListener struct {
	net.Listener
	blocked func(netip.Addr) bool
}

func NewFilterListener(listener net.Listener, blocked func(netip.Addr) bool) *FilterListener {
	return &FilterListener{Listener: listener, blocked: blocked}
}

func (listener *FilterListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		address, _, splitErr := net.SplitHostPort(connection.RemoteAddr().String())
		ip, parseErr := netip.ParseAddr(address)
		if splitErr == nil && parseErr == nil && listener.blocked != nil && listener.blocked(ip.Unmap()) {
			_ = connection.Close()
			continue
		}
		return connection, nil
	}
}
