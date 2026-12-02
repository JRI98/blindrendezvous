package encrypted_rwc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"

	"github.com/JRI98/blindrendezvous/internal/hkdfsha256"
	"github.com/JRI98/blindrendezvous/internal/x25519"
	"github.com/JRI98/blindrendezvous/internal/xchacha20poly1305"
)

const MAX_SEGMENT_SIZE = 1 << 16 // 64 KiB

const headerSize = 2 + 8

type EncryptedRWC struct {
	inner      io.ReadWriteCloser
	sendKey    []byte
	receiveKey []byte

	readMu                    sync.Mutex
	receiveBuffer             []byte
	receiveNextSequenceNumber uint64

	writeMu                sync.Mutex
	sendNextSequenceNumber uint64
}

func NewX25519EncryptedRWC(rwc io.ReadWriteCloser, ownPrivateKey *x25519.PrivateKey, peerPublicKey *x25519.PublicKey) (*EncryptedRWC, error) {
	if rwc == nil {
		return nil, errors.New("inner ReadWriteCloser must not be nil")
	}
	if ownPrivateKey == nil {
		return nil, errors.New("own private key must not be nil")
	}
	if peerPublicKey == nil {
		return nil, errors.New("peer public key must not be nil")
	}

	ownPublicKeyBytes := ownPrivateKey.PublicKey().Bytes()
	peerPublicKeyBytes := peerPublicKey.Bytes()

	cmp := bytes.Compare(ownPublicKeyBytes, peerPublicKeyBytes)
	if cmp == 0 {
		return nil, errors.New("own and peer public keys must be distinct")
	}

	sharedSecret, err := x25519.ECDH(ownPrivateKey, peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute shared secret: %w", err)
	}

	var salt []byte
	var sendInfo, receiveInfo string
	if cmp < 0 {
		salt = slices.Concat(ownPublicKeyBytes, peerPublicKeyBytes)
		sendInfo = "blindrendezvous-v1-low-to-high"
		receiveInfo = "blindrendezvous-v1-high-to-low"
	} else {
		salt = slices.Concat(peerPublicKeyBytes, ownPublicKeyBytes)
		sendInfo = "blindrendezvous-v1-high-to-low"
		receiveInfo = "blindrendezvous-v1-low-to-high"
	}

	prk, err := hkdfsha256.Extract(sharedSecret, salt)
	if err != nil {
		return nil, fmt.Errorf("failed to extract pseudorandom key: %w", err)
	}

	sendKey, err := hkdfsha256.Expand(prk, sendInfo, xchacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive send key: %w", err)
	}

	receiveKey, err := hkdfsha256.Expand(prk, receiveInfo, xchacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive receive key: %w", err)
	}

	return &EncryptedRWC{
		inner:      rwc,
		sendKey:    sendKey,
		receiveKey: receiveKey,
	}, nil
}

func (rwc *EncryptedRWC) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	rwc.readMu.Lock()
	defer rwc.readMu.Unlock()

	if len(rwc.receiveBuffer) > 0 {
		n := copy(p, rwc.receiveBuffer)
		rwc.receiveBuffer = rwc.receiveBuffer[n:]
		if len(rwc.receiveBuffer) == 0 {
			rwc.receiveBuffer = nil
		}
		return n, nil
	}

	var header [headerSize]byte
	_, err := io.ReadFull(rwc.inner, header[:])
	if err != nil {
		if err == io.EOF {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("failed to read header: %w", err)
	}

	if rwc.receiveNextSequenceNumber == math.MaxUint64 {
		return 0, errors.New("sequence number exhausted")
	}

	segmentLen := int(binary.LittleEndian.Uint16(header[:2])) + 1
	segmentSequenceNumber := binary.LittleEndian.Uint64(header[2:])
	if segmentSequenceNumber != rwc.receiveNextSequenceNumber {
		return 0, fmt.Errorf("expected sequence number %d, got %d", rwc.receiveNextSequenceNumber, segmentSequenceNumber)
	}

	segmentEncrypted := make([]byte, segmentLen+xchacha20poly1305.NonceSize+xchacha20poly1305.Overhead)
	_, err = io.ReadFull(rwc.inner, segmentEncrypted)
	if err != nil {
		if err == io.EOF {
			return 0, fmt.Errorf("failed to read encrypted payload: %w", io.ErrUnexpectedEOF)
		}
		return 0, fmt.Errorf("failed to read encrypted payload: %w", err)
	}

	plaintext, err := xchacha20poly1305.Decrypt(segmentEncrypted, rwc.receiveKey, header[:])
	if err != nil {
		return 0, fmt.Errorf("failed to decrypt payload: %w", err)
	}
	rwc.receiveNextSequenceNumber++

	n := copy(p, plaintext)
	if n < len(plaintext) {
		rwc.receiveBuffer = plaintext[n:]
	}
	return n, nil
}

func (rwc *EncryptedRWC) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	rwc.writeMu.Lock()
	defer rwc.writeMu.Unlock()

	written := 0
	for segment := range slices.Chunk(p, MAX_SEGMENT_SIZE) {
		if rwc.sendNextSequenceNumber == math.MaxUint64 {
			return written, errors.New("sequence number exhausted")
		}

		var header [headerSize]byte
		binary.LittleEndian.PutUint16(header[:2], uint16(len(segment)-1))
		binary.LittleEndian.PutUint64(header[2:], rwc.sendNextSequenceNumber)

		encrypted, err := xchacha20poly1305.Encrypt(segment, rwc.sendKey, header[:])
		if err != nil {
			return written, fmt.Errorf("failed to encrypt payload: %w", err)
		}

		frame := slices.Concat(header[:], encrypted)
		if _, err := rwc.inner.Write(frame); err != nil {
			return written, fmt.Errorf("failed to write encrypted payload: %w", err)
		}

		rwc.sendNextSequenceNumber++
		written += len(segment)
	}

	return written, nil
}

func (rwc *EncryptedRWC) Close() error {
	return rwc.inner.Close()
}
