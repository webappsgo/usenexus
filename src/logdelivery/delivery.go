package logdelivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

const maximumBatchAttempts = 8

type event struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"msg"`
	Fields  map[string]any `json:"fields,omitempty"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

type lokiRequest struct {
	Streams []lokiStream `json:"streams"`
}

// LokiStatus exposes only the fields allowed by the read-only delivery API.
type LokiStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

type Delivery struct {
	cancel  context.CancelFunc
	queues  []*sinkQueue
	wait    sync.WaitGroup
	dropped atomic.Uint64
	secrets []string
}

type sinkQueue struct {
	name         string
	forwardDebug bool
	queue        chan event
	send         func(context.Context, []event) error
	interval     time.Duration
	batchSize    int
	logger       *slog.Logger
	mu           sync.Mutex
	state        string
	lastOK       *time.Time
	lastFailure  *string
	lastWarn     time.Time
}

// New creates optional asynchronous sinks. The warning logger must be the
// underlying local logger so delivery failures cannot be recursively shipped.
func New(ctx context.Context, cfg config.RemoteLogsConfig, configDir string, local *slog.Logger) (*Delivery, error) {
	return NewWithSecrets(ctx, cfg, configDir, local, nil)
}

func NewWithSecrets(ctx context.Context, cfg config.RemoteLogsConfig, configDir string, local *slog.Logger, secrets []string) (*Delivery, error) {
	if local == nil {
		local = slog.Default()
	}
	if err := config.ValidateRemoteLogs(cfg); err != nil {
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	delivery := &Delivery{cancel: cancel, secrets: append([]string(nil), secrets...)}
	if cfg.Loki.Enabled {
		interval, _ := time.ParseDuration(cfg.Loki.FlushInterval)
		queue := &sinkQueue{name: "loki", forwardDebug: cfg.Loki.ForwardDebug, queue: make(chan event, cfg.Loki.QueueCapacity), interval: interval, batchSize: cfg.Loki.BatchSize, logger: local, state: "idle"}
		queue.send = makeLokiSender(cfg.Loki)
		delivery.queues = append(delivery.queues, queue)
	}
	if cfg.Syslog.Enabled {
		sender, err := makeSyslogSender(cfg.Syslog, configDir)
		if err != nil {
			cancel()
			return nil, err
		}
		queue := &sinkQueue{name: "syslog", forwardDebug: cfg.Syslog.ForwardDebug, queue: make(chan event, 10000), interval: time.Second, batchSize: 100, logger: local, state: "idle", send: sender}
		delivery.queues = append(delivery.queues, queue)
	}
	for _, queue := range delivery.queues {
		delivery.wait.Add(1)
		go func(queue *sinkQueue) {
			defer delivery.wait.Done()
			queue.run(child)
		}(queue)
	}
	return delivery, nil
}

func (d *Delivery) Close() {
	if d == nil {
		return
	}
	d.cancel()
	d.wait.Wait()
}

// Send enqueues without blocking. When a bounded queue is full, it drops the
// newest event and emits at most one local warning per minute per sink.
func (d *Delivery) Send(record event) {
	if d == nil {
		return
	}
	record.Message = redact(record.Message, d.secrets)
	if len(record.Fields) > 0 {
		fields := make(map[string]any, len(record.Fields))
		for key, value := range record.Fields {
			fields[redact(key, d.secrets)] = redactValue(reflect.ValueOf(value), key, d.secrets)
		}
		record.Fields = fields
	}
	for _, queue := range d.queues {
		if !queue.forwardDebug && (record.Level == "DEBUG" || record.Fields["category"] == "debug") {
			continue
		}
		select {
		case queue.queue <- record:
		default:
			d.dropped.Add(1)
			queue.warn("queue_full", "remote log queue is full; newest event dropped")
		}
	}
}

// SendLog queues a structured event from a non-slog producer such as the
// tamper-evident audit writer.
func (d *Delivery) SendLog(category, level, message string, fields map[string]any) {
	d.SendLogAt(category, level, message, time.Now().UTC(), fields)
}

func (d *Delivery) SendLogAt(category, level, message string, timestamp time.Time, fields map[string]any) {
	if d == nil {
		return
	}
	copy := make(map[string]any, len(fields)+1)
	for key, value := range fields {
		copy[key] = value
	}
	copy["category"] = category
	d.Send(event{Time: timestamp.UTC(), Level: strings.ToUpper(level), Message: message, Fields: copy})
}

func (d *Delivery) DroppedEvents() uint64 {
	if d == nil {
		return 0
	}
	return d.dropped.Load()
}

func (d *Delivery) LokiStatus() LokiStatus {
	status := LokiStatus{Enabled: false, State: "disabled", QueueDepth: 0}
	if d == nil {
		return status
	}
	for _, queue := range d.queues {
		if queue.name != "loki" {
			continue
		}
		queue.mu.Lock()
		status.Enabled = true
		status.State = queue.state
		status.QueueDepth = len(queue.queue)
		if queue.lastOK != nil {
			copy := *queue.lastOK
			status.LastSuccessAt = &copy
		}
		if queue.lastFailure != nil {
			copy := *queue.lastFailure
			status.LastFailureCode = &copy
		}
		queue.mu.Unlock()
		return status
	}
	return status
}

func (queue *sinkQueue) run(ctx context.Context) {
	timer := time.NewTimer(queue.interval)
	defer timer.Stop()
	batch := make([]event, 0, queue.batchSize)
	for {
		select {
		case <-ctx.Done():
			queue.flushOnStop(batch)
			return
		case record := <-queue.queue:
			batch = append(batch, record)
			if ctx.Err() != nil {
				queue.flushOnStop(batch)
				return
			}
			for len(batch) < queue.batchSize {
				select {
				case next := <-queue.queue:
					batch = append(batch, next)
				default:
				}
				if len(batch) >= queue.batchSize {
					break
				}
				if len(queue.queue) == 0 {
					break
				}
			}
			if ctx.Err() != nil {
				queue.flushOnStop(batch)
				return
			}
			if len(batch) >= queue.batchSize {
				queue.deliver(ctx, batch)
				batch = batch[:0]
				resetTimer(timer, queue.interval)
			}
		case <-timer.C:
			if ctx.Err() != nil {
				queue.flushOnStop(batch)
				return
			}
			if len(batch) > 0 {
				queue.deliver(ctx, batch)
				batch = batch[:0]
			}
			timer.Reset(queue.interval)
		}
	}
}

func (queue *sinkQueue) flushOnStop(batch []event) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		for len(batch) < queue.batchSize {
			select {
			case record := <-queue.queue:
				batch = append(batch, record)
			default:
			}
			if len(batch) >= queue.batchSize || len(queue.queue) == 0 {
				break
			}
		}
		if len(batch) == 0 {
			return
		}
		queue.deliver(ctx, batch)
		batch = batch[:0]
	}
}

func (queue *sinkQueue) deliver(ctx context.Context, batch []event) {
	queue.setState("sending", nil)
	delay := 100 * time.Millisecond
	var err error
	for attempt := 0; attempt < maximumBatchAttempts; attempt++ {
		if err = queue.send(ctx, batch); err == nil {
			now := time.Now().UTC()
			queue.mu.Lock()
			queue.state, queue.lastOK, queue.lastFailure = "idle", &now, nil
			queue.mu.Unlock()
			return
		}
		if !isTransient(err) || attempt+1 == maximumBatchAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
	code := failureCode(err)
	queue.setState("error", &code)
	queue.warn(code, "remote log delivery failed")
}

func (queue *sinkQueue) setState(state string, failure *string) {
	queue.mu.Lock()
	queue.state = state
	queue.lastFailure = failure
	queue.mu.Unlock()
}

func (queue *sinkQueue) warn(code, message string) {
	queue.mu.Lock()
	if time.Since(queue.lastWarn) < time.Minute {
		queue.mu.Unlock()
		return
	}
	queue.lastWarn = time.Now()
	queue.mu.Unlock()
	queue.logger.Warn(message, "sink", queue.name, "failure_code", code)
}

func makeLokiSender(settings config.LokiLogConfig) func(context.Context, []event) error {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return func(ctx context.Context, batch []event) (resultErr error) {
		grouped := make(map[string]*lokiStream)
		for _, record := range batch {
			labels := make(map[string]string, len(settings.Labels)+1)
			for key, value := range settings.Labels {
				labels[key] = value
			}
			labels["level"] = strings.ToLower(record.Level)
			keyBytes, _ := json.Marshal(labels)
			key := string(keyBytes)
			stream := grouped[key]
			if stream == nil {
				stream = &lokiStream{Stream: labels}
				grouped[key] = stream
			}
			line, err := json.Marshal(record)
			if err != nil {
				return errors.New("encode")
			}
			stream.Values = append(stream.Values, [2]string{fmt.Sprint(record.Time.UnixNano()), string(line)})
		}
		payload := lokiRequest{Streams: make([]lokiStream, 0, len(grouped))}
		for _, stream := range grouped {
			payload.Streams = append(payload.Streams, *stream)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return errors.New("encode")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, settings.PushURL, bytes.NewReader(body))
		if err != nil {
			return errors.New("request")
		}
		request.Header.Set("Content-Type", "application/json")
		if settings.TenantID != "" {
			request.Header.Set("X-Scope-OrgID", settings.TenantID)
		}
		switch settings.Auth.Type {
		case "bearer":
			request.Header.Set("Authorization", "Bearer "+settings.Auth.BearerToken)
		case "basic":
			request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(settings.Auth.Username+":"+settings.Auth.Password)))
		}
		response, err := client.Do(request)
		if err != nil {
			return errors.New("network")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return &statusError{status: response.StatusCode}
		}
		return nil
	}
}

type statusError struct{ status int }

func (e *statusError) Error() string { return fmt.Sprintf("remote HTTP status %d", e.status) }

func isTransient(err error) bool {
	var status *statusError
	if errors.As(err, &status) {
		return status.status == http.StatusTooManyRequests || status.status >= 500
	}
	return err != nil && (err.Error() == "network" || err.Error() == "write")
}

func failureCode(err error) string {
	var status *statusError
	if errors.As(err, &status) {
		switch {
		case status.status == http.StatusTooManyRequests:
			return "http_429"
		case status.status >= 500:
			return "http_5xx"
		case status.status >= 300 && status.status < 400:
			return "http_3xx"
		default:
			return "http_4xx"
		}
	}
	if err == nil {
		return "unknown"
	}
	if code := err.Error(); code == "encode" || code == "request" || code == "network" || code == "tls" || code == "address" || code == "write" || code == "udp_write" {
		return code
	}
	return "delivery"
}

func makeSyslogSender(settings config.SyslogLogConfig, configDir string) (func(context.Context, []event) error, error) {
	address, err := syslogAddress(settings.Address, settings.Transport)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if settings.Transport == "tls" {
		tlsConfig, err = syslogTLSConfig(settings, configDir, address)
		if err != nil {
			return nil, err
		}
	}
	return func(ctx context.Context, batch []event) (resultErr error) {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		var connection net.Conn
		switch settings.Transport {
		case "udp":
			connection, err = dialer.DialContext(ctx, "udp", address)
		case "tcp":
			connection, err = dialer.DialContext(ctx, "tcp", address)
		case "tls":
			tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsConfig}
			connection, err = tlsDialer.DialContext(ctx, "tcp", address)
		}
		if err != nil {
			return errors.New("network")
		}
		defer func() {
			if err := connection.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("close syslog connection: %w", err))
			}
		}()
		if err := connection.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return errors.New("write")
		}
		for _, record := range batch {
			message := formatRFC5424(settings.Facility, settings.AppName, record)
			var payload []byte
			if settings.Transport == "udp" {
				payload = []byte(message)
			} else {
				payload = []byte(fmt.Sprintf("%d %s", len(message), message))
			}
			var writeErr error
			if settings.Transport == "udp" {
				_, writeErr = connection.Write(payload)
			} else {
				_, writeErr = io.Copy(connection, bytes.NewReader(payload))
			}
			if writeErr != nil {
				if settings.Transport == "udp" {
					return errors.New("udp_write")
				}
				return errors.New("write")
			}
		}
		return nil
	}, nil
}

func syslogTLSConfig(settings config.SyslogLogConfig, configDir, address string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("address")
	}
	verify := settings.TLS.VerifyPeer == nil || *settings.TLS.VerifyPeer
	result := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: !verify} //nolint:gosec // Verification is disabled only by an explicit operator setting.
	sslDir := filepath.Join(configDir, "ssl")
	sslInfo, err := os.Lstat(sslDir)
	if err != nil || !sslInfo.IsDir() || sslInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("tls")
	}
	resolve := func(name string) (string, error) {
		if !filepath.IsLocal(name) || filepath.Clean(name) != name {
			return "", errors.New("tls")
		}
		current := sslDir
		parts := strings.Split(name, string(os.PathSeparator))
		for index, part := range parts {
			if part == "" || part == "." || part == ".." {
				return "", errors.New("tls")
			}
			current = filepath.Join(current, part)
			info, err := os.Lstat(current)
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("tls")
			}
			if index == len(parts)-1 {
				if !info.Mode().IsRegular() {
					return "", errors.New("tls")
				}
			} else if !info.IsDir() {
				return "", errors.New("tls")
			}
		}
		return current, nil
	}
	if settings.TLS.CAFile != "" {
		caPath, err := resolve(settings.TLS.CAFile)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(caPath)
		if err != nil {
			return nil, errors.New("tls")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("tls")
		}
		result.RootCAs = pool
	}
	if settings.TLS.ClientCertFile != "" {
		certPath, err := resolve(settings.TLS.ClientCertFile)
		if err != nil {
			return nil, err
		}
		keyPath, err := resolve(settings.TLS.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(keyPath)
		if err != nil || info.Mode().Perm() != 0600 {
			return nil, errors.New("tls")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, errors.New("tls")
		}
		result.Certificates = []tls.Certificate{certificate}
	}
	return result, nil
}

func syslogAddress(value, transport string) (string, error) {
	if _, _, err := net.SplitHostPort(value); err == nil {
		return value, nil
	}
	if ip := net.ParseIP(strings.Trim(value, "[]")); ip != nil {
		value = ip.String()
	}
	port := "514"
	if transport == "tls" {
		port = "6514"
	}
	return net.JoinHostPort(strings.Trim(value, "[]"), port), nil
}

func resetTimer(timer *time.Timer, duration time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(duration)
}
