package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"sync"

	"github.com/JRI98/blindrendezvous/internal/x25519"
)

type PendingConnectionsStore struct {
	mu                 sync.Mutex
	pendingConnections map[[x25519.PublicKeySize]byte]net.Conn
}

func (s *PendingConnectionsStore) matchOrStore(conn net.Conn, own, target [x25519.PublicKeySize]byte) net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()

	if match, exists := s.pendingConnections[target]; exists {
		delete(s.pendingConnections, target)
		return match
	}

	s.pendingConnections[own] = conn
	return nil
}

func closeWrite(conn net.Conn) {
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}
}

func handleConnection(conn net.Conn, store *PendingConnectionsStore) {
	slog.Info("Accepted connection", slog.String("remote_address", conn.RemoteAddr().String()))

	var handshake [2 * x25519.PublicKeySize]byte
	if _, err := io.ReadFull(conn, handshake[:]); err != nil {
		slog.Error("Error reading handshake", slog.Any("error", err))
		conn.Close()
		return
	}

	var own, target [x25519.PublicKeySize]byte
	copy(own[:], handshake[:x25519.PublicKeySize])
	copy(target[:], handshake[x25519.PublicKeySize:])

	if own == target {
		conn.Close()
		return
	}

	slog.Info("Received handshake",
		slog.String("remote_address", conn.RemoteAddr().String()),
		slog.String("own_public_key", hex.EncodeToString(own[:])),
		slog.String("target_public_key", hex.EncodeToString(target[:])),
	)

	match := store.matchOrStore(conn, own, target)
	if match == nil {
		return
	}
	defer conn.Close()
	defer match.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(match, conn); err != nil {
			conn.Close()
			match.Close()
			return
		}
		closeWrite(match)
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(conn, match); err != nil {
			conn.Close()
			match.Close()
			return
		}
		closeWrite(conn)
	}()
	wg.Wait()
}

func main() {
	var port uint64
	flag.Uint64Var(&port, "port", 0, "port")
	flag.Parse()

	if port == 0 || port > math.MaxUint16 {
		flag.Usage()
		return
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		slog.Error("Error in Listen", slog.Any("error", err))
		return
	}
	defer listener.Close()

	slog.Info("Listening for TCP connections", slog.Uint64("port", port))

	store := &PendingConnectionsStore{
		pendingConnections: make(map[[x25519.PublicKeySize]byte]net.Conn),
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			slog.Error("Error in Accept", slog.Any("error", err))
			return
		}
		go handleConnection(conn, store)
	}
}
