package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"slices"
	"strings"

	"github.com/JRI98/blindrendezvous/encrypted_rwc"
	"github.com/JRI98/blindrendezvous/internal/x25519"
)

func main() {
	var serverAddress, filePath string
	flag.StringVar(&serverAddress, "server", "", "server address")
	flag.StringVar(&filePath, "file", "", "file path to write")
	flag.Parse()

	if serverAddress == "" || filePath == "" {
		flag.Usage()
		return
	}

	ownPub, ownPriv := x25519.Generate()
	fmt.Println("My public key:", hex.EncodeToString(ownPub.Bytes()))

	fmt.Print("Insert peer public key: ")
	peerKeyHex, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(peerKeyHex) == 0 {
		slog.Error("Error reading peer public key", slog.Any("error", err))
		return
	}

	peerPubBytes, err := hex.DecodeString(strings.TrimSpace(peerKeyHex))
	if err != nil {
		slog.Error("Error decoding peer public key", slog.Any("error", err))
		return
	}

	peerPub, err := x25519.PublicKeyFromBytes(peerPubBytes)
	if err != nil {
		slog.Error("Invalid peer public key", slog.Any("error", err))
		return
	}

	conn, err := net.Dial("tcp", serverAddress)
	if err != nil {
		slog.Error("Error dialing server", slog.Any("error", err))
		return
	}
	defer conn.Close()

	if _, err := conn.Write(slices.Concat(ownPub.Bytes(), peerPub.Bytes())); err != nil {
		slog.Error("Error sending handshake", slog.Any("error", err))
		return
	}

	encConn, err := encrypted_rwc.NewX25519EncryptedRWC(conn, ownPriv, peerPub)
	if err != nil {
		slog.Error("Error creating EncryptedRWC", slog.Any("error", err))
		return
	}
	defer encConn.Close()

	var sizeBytes [8]byte
	if _, err := io.ReadFull(encConn, sizeBytes[:]); err != nil {
		slog.Error("Error reading file size", slog.Any("error", err))
		return
	}

	sizeUint := binary.LittleEndian.Uint64(sizeBytes[:])
	if sizeUint > math.MaxInt64 {
		slog.Error("Received file size exceeds maximum int64", slog.Uint64("size", sizeUint))
		return
	}

	file, err := os.Create(filePath)
	if err != nil {
		slog.Error("Error creating file", slog.Any("error", err))
		return
	}

	n, copyErr := io.CopyN(file, encConn, int64(sizeUint))
	closeErr := file.Close()
	if copyErr != nil {
		slog.Error("Error receiving file", slog.Any("error", copyErr))
		return
	}
	if closeErr != nil {
		slog.Error("Error closing file", slog.Any("error", closeErr))
		return
	}

	slog.Info("File received", slog.String("file", filePath), slog.Int64("bytes", n))
}
