package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

type PeerDeliveryWorker struct {
	Store           *store.Store
	InstallationKey []byte
	Logger          *slog.Logger
	OnDelivered     func()
}

func (w *PeerDeliveryWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		if w.Store != nil {
			if _, err := w.DeliverBatch(ctx, 25); err != nil && ctx.Err() == nil {
				w.logger().Error("process peer article queue", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *PeerDeliveryWorker) DeliverBatch(ctx context.Context, limit int) (int, error) {
	if w.Store == nil {
		return 0, errors.New("peer delivery store is required")
	}
	if limit < 1 || limit > 250 {
		limit = 25
	}
	processed := 0
	for processed < limit {
		delivery, err := w.Store.NextPeerDelivery(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return processed, nil
		}
		if err != nil {
			return processed, err
		}
		if err := sendPeerArticle(ctx, w.InstallationKey, delivery); err != nil {
			delay := time.Minute * time.Duration(math.Pow(2, float64(min(delivery.Attempts, 8))))
			if delay > 6*time.Hour {
				delay = 6 * time.Hour
			}
			if retryErr := w.Store.RetryPeerDelivery(ctx, delivery.ID, delivery.Attempts, time.Now().Add(delay), err.Error()); retryErr != nil {
				return processed, fmt.Errorf("peer feed failed (%v) and retry could not be saved: %w", err, retryErr)
			}
			w.logger().Warn("peer article delivery failed; retry scheduled", "peer_id", delivery.Peer.ID, "message_id", delivery.MessageID, "attempt", delivery.Attempts+1, "error", err)
			processed++
			continue
		}
		if err := w.Store.CompletePeerDelivery(ctx, delivery.ID); err != nil {
			return processed, err
		}
		if w.OnDelivered != nil {
			w.OnDelivered()
		}
		processed++
	}
	return processed, nil
}

func sendPeerArticle(ctx context.Context, key []byte, delivery store.PeerDelivery) (resultErr error) {
	peer := delivery.Peer
	if peer.AuthUser != "" && !peer.TLS {
		return errors.New("peer authentication requires TLS")
	}
	address := net.JoinHostPort(peer.Hostname, strconv.Itoa(peer.Port))
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to peer: %w", err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, connection.Close())
	}()
	_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
	if peer.TLS {
		secure := tls.Client(connection, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: peer.Hostname})
		if err := secure.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("establish peer TLS: %w", err)
		}
		connection = secure
	}
	reader := bufio.NewReaderSize(connection, 32*1024)
	writer := bufio.NewWriterSize(connection, 32*1024)
	readStatus := func() (int, string, error) {
		line, err := readPeerLine(reader, 8192)
		if err != nil {
			return 0, "", err
		}
		if len(line) < 3 {
			return 0, "", errors.New("peer returned an invalid NNTP status")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, "", errors.New("peer returned an invalid NNTP status")
		}
		return code, line, nil
	}
	writeCommand := func(command string) error {
		if _, err := writer.WriteString(command + "\r\n"); err != nil {
			return err
		}
		return writer.Flush()
	}
	code, _, err := readStatus()
	if err != nil || code != 200 && code != 201 {
		return fmt.Errorf("peer greeting rejected: status %d (%v)", code, err)
	}
	if peer.AuthUser != "" {
		password, err := DecryptSecret(key, peer.CredentialCiphertext)
		if err != nil {
			return fmt.Errorf("decrypt peer credentials: %w", err)
		}
		defer clear(password)
		if strings.ContainsAny(string(password), "\r\n") {
			return errors.New("peer password contains invalid command characters")
		}
		if err := writeCommand("AUTHINFO USER " + peer.AuthUser); err != nil {
			return fmt.Errorf("send peer username: %w", err)
		}
		code, _, err := readStatus()
		if err != nil || code != 381 {
			return fmt.Errorf("peer rejected authentication username: status %d (%v)", code, err)
		}
		if err := writeCommand("AUTHINFO PASS " + string(password)); err != nil {
			return fmt.Errorf("send peer password: %w", err)
		}
		code, _, err = readStatus()
		if err != nil || code != 281 {
			return fmt.Errorf("peer rejected authentication: status %d (%v)", code, err)
		}
	}
	if err := writeCommand("IHAVE " + delivery.MessageID); err != nil {
		return fmt.Errorf("offer article to peer: %w", err)
	}
	code, line, err := readStatus()
	if err != nil {
		return fmt.Errorf("read peer IHAVE response: %w", err)
	}
	if code == 435 {
		return nil
	}
	if code != 335 {
		return fmt.Errorf("peer deferred or rejected article: %s", line)
	}
	if err := writePeerArticle(writer, delivery.Article); err != nil {
		return fmt.Errorf("send peer article: %w", err)
	}
	code, line, err = readStatus()
	if err != nil {
		return fmt.Errorf("read peer article response: %w", err)
	}
	if code != 235 && code != 435 {
		return fmt.Errorf("peer rejected article: %s", line)
	}
	return nil
}

func readPeerLine(reader *bufio.Reader, limit int) (string, error) {
	var line strings.Builder
	for {
		part, err := reader.ReadSlice('\n')
		if len(part)+line.Len() > limit {
			return "", errors.New("peer NNTP response exceeds size limit")
		}
		line.Write(part)
		if err == nil {
			return strings.TrimSpace(line.String()), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && line.Len() == 0 {
				return "", io.EOF
			}
			return "", err
		}
	}
}

func writePeerArticle(writer *bufio.Writer, article []byte) error {
	reader := bufio.NewReader(strings.NewReader(string(article)))
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if strings.HasPrefix(line, ".") {
				line = "." + line
			}
			if _, writeErr := writer.WriteString(line + "\r\n"); writeErr != nil {
				return writeErr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if _, err := writer.WriteString(".\r\n"); err != nil {
		return err
	}
	return writer.Flush()
}

func (w *PeerDeliveryWorker) logger() *slog.Logger {
	if w.Logger != nil {
		return w.Logger
	}
	return slog.Default()
}
