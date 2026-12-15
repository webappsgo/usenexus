package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

const maxPeerPullBatch = 10000

type PeerPullWorker struct {
	Store           *store.Store
	Articles        *ArticleService
	InstallationKey []byte
	Logger          Logger
	OnIngest        func()
}

type Logger interface {
	Warn(string, ...any)
	Error(string, ...any)
}

func (w *PeerPullWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := w.SyncPeers(ctx); err != nil && ctx.Err() == nil {
			if w.Logger != nil {
				w.Logger.Warn("peer pull cycle had failures", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *PeerPullWorker) SyncPeers(ctx context.Context) error {
	if w.Store == nil || w.Articles == nil {
		return errors.New("peer pull store and article service are required")
	}
	peers, err := w.Store.ListPeers(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, peer := range peers {
		if !peer.Enabled || peer.Direction != "in" && peer.Direction != "both" {
			continue
		}
		if _, err := w.PullPeer(ctx, peer); err != nil {
			failures = append(failures, fmt.Errorf("peer %s: %w", peer.ID, err))
			if w.Logger != nil {
				w.Logger.Warn("passive peer pull failed", "peer_id", peer.ID, "error", err)
			}
		}
	}
	return errors.Join(failures...)
}

func (w *PeerPullWorker) PullPeer(ctx context.Context, peer store.Peer) (result int, resultErr error) {
	if !peer.Enabled || peer.Direction != "in" && peer.Direction != "both" {
		return 0, errors.New("peer is not enabled for inbound feed")
	}
	cursor, err := w.Store.PeerPullCursor(ctx, peer.ID)
	if errors.Is(err, sql.ErrNoRows) {
		cursor = peer.CreatedAt
		if cursor.IsZero() {
			cursor = time.Now().UTC()
		}
	} else if err != nil {
		return 0, err
	}
	connection, reader, writer, err := openPeerPullConnection(ctx, w.InstallationKey, peer)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err := connection.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close peer pull connection: %w", err))
		}
	}()
	_ = connection.SetDeadline(time.Now().Add(45 * time.Second))
	if err := writeNNTPCommand(writer, "NEWNEWS "+peer.Wildmat+" "+cursor.UTC().Format("060102 150405")+" GMT"); err != nil {
		return 0, fmt.Errorf("request peer NEWNEWS: %w", err)
	}
	code, line, err := readNNTPStatus(reader)
	if err != nil || code != 230 {
		return 0, fmt.Errorf("peer NEWNEWS rejected: %s (%v)", line, err)
	}
	messageIDs := make([]string, 0)
	for {
		line, err := readPeerLine(reader, 8192)
		if err != nil {
			return 0, fmt.Errorf("read peer NEWNEWS list: %w", err)
		}
		if line == "." {
			break
		}
		if messageIDPattern.MatchString(line) {
			if len(messageIDs) >= maxPeerPullBatch {
				return 0, errors.New("peer NEWNEWS response exceeds the article limit")
			}
			messageIDs = append(messageIDs, line)
		}
	}
	for _, messageID := range messageIDs {
		if err := writeNNTPCommand(writer, "ARTICLE "+messageID); err != nil {
			return 0, fmt.Errorf("request peer article: %w", err)
		}
		code, _, err := readNNTPStatus(reader)
		if err != nil {
			return 0, fmt.Errorf("read peer ARTICLE response: %w", err)
		}
		if code != 220 {
			continue
		}
		article, err := readPeerArticle(reader)
		if err != nil {
			return 0, fmt.Errorf("read peer article %s: %w", messageID, err)
		}
		result, err := w.Articles.IngestPeer(ctx, article, peer)
		if err != nil {
			if errors.Is(err, ErrStalePeerArticle) || strings.Contains(err.Error(), "peer article path contains this server") || strings.Contains(err.Error(), "article does not match peer group filter") || strings.Contains(err.Error(), "no group accepting peer feeds") {
				continue
			}
			if strings.Contains(err.Error(), "duplicate") {
				continue
			}
			return 0, fmt.Errorf("ingest peer article %s: %w", messageID, err)
		}
		if !result.Duplicate && w.OnIngest != nil {
			w.OnIngest()
		}
	}
	if err := w.Store.SavePeerPullCursor(ctx, peer.ID, time.Now().UTC()); err != nil {
		return 0, err
	}
	return len(messageIDs), nil
}

func openPeerPullConnection(ctx context.Context, key []byte, peer store.Peer) (net.Conn, *bufio.Reader, *bufio.Writer, error) {
	if peer.AuthUser != "" && !peer.TLS {
		return nil, nil, nil, errors.New("peer authentication requires TLS")
	}
	address := net.JoinHostPort(peer.Hostname, strconv.Itoa(peer.Port))
	connection, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect to peer: %w", err)
	}
	_ = connection.SetDeadline(time.Now().Add(45 * time.Second))
	closeWithError := func(cause error) error {
		return errors.Join(cause, connection.Close())
	}
	if peer.TLS {
		secure := tls.Client(connection, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: peer.Hostname})
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, nil, nil, closeWithError(fmt.Errorf("establish peer TLS: %w", err))
		}
		connection = secure
	}
	reader := bufio.NewReaderSize(connection, 32*1024)
	writer := bufio.NewWriterSize(connection, 32*1024)
	code, line, err := readNNTPStatus(reader)
	if err != nil || code != 200 && code != 201 {
		return nil, nil, nil, closeWithError(fmt.Errorf("peer greeting rejected: %s (%v)", line, err))
	}
	if peer.AuthUser != "" {
		password, err := DecryptSecret(key, peer.CredentialCiphertext)
		if err != nil {
			return nil, nil, nil, closeWithError(fmt.Errorf("decrypt peer credentials: %w", err))
		}
		if strings.ContainsAny(string(password), "\r\n") {
			clear(password)
			return nil, nil, nil, closeWithError(errors.New("peer password contains invalid command characters"))
		}
		if err := writeNNTPCommand(writer, "AUTHINFO USER "+peer.AuthUser); err != nil {
			clear(password)
			return nil, nil, nil, closeWithError(err)
		}
		code, line, err := readNNTPStatus(reader)
		if err != nil || code != 381 {
			clear(password)
			return nil, nil, nil, closeWithError(fmt.Errorf("peer rejected authentication username: %s (%v)", line, err))
		}
		if err := writeNNTPCommand(writer, "AUTHINFO PASS "+string(password)); err != nil {
			clear(password)
			return nil, nil, nil, closeWithError(err)
		}
		clear(password)
		code, line, err = readNNTPStatus(reader)
		if err != nil || code != 281 {
			return nil, nil, nil, closeWithError(fmt.Errorf("peer rejected authentication: %s (%v)", line, err))
		}
	}
	return connection, reader, writer, nil
}

func writeNNTPCommand(writer *bufio.Writer, command string) error {
	if strings.ContainsAny(command, "\r\n") {
		return errors.New("NNTP command contains an invalid line break")
	}
	if _, err := writer.WriteString(command + "\r\n"); err != nil {
		return err
	}
	return writer.Flush()
}

func readNNTPStatus(reader *bufio.Reader) (int, string, error) {
	line, err := readPeerLine(reader, 8192)
	if err != nil {
		return 0, "", err
	}
	if len(line) < 3 {
		return 0, line, errors.New("peer returned an invalid NNTP status")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, errors.New("peer returned an invalid NNTP status")
	}
	return code, line, nil
}

func readPeerArticle(reader *bufio.Reader) ([]byte, error) {
	var article bytes.Buffer
	for article.Len() <= MaxArticleBytes {
		line, err := readPeerWireLine(reader, MaxArticleBytes+2)
		if err != nil {
			return nil, err
		}
		if line == ".\r\n" || line == ".\n" {
			return article.Bytes(), nil
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		if article.Len()+len(line) > MaxArticleBytes {
			return nil, errors.New("peer article exceeds size limit")
		}
		article.WriteString(line)
	}
	return nil, errors.New("peer article exceeds size limit")
}

func readPeerWireLine(reader *bufio.Reader, limit int) (string, error) {
	var line strings.Builder
	for {
		part, err := reader.ReadSlice('\n')
		if len(part)+line.Len() > limit {
			return "", errors.New("peer article line exceeds size limit")
		}
		line.Write(part)
		if err == nil {
			return line.String(), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}
