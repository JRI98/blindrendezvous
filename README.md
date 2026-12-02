# blindrendezvous

A Go implementation of an end-to-end encrypted rendezvous tunneling protocol. `encrypted_rwc` wraps any `io.ReadWriteCloser` with XChaCha20-Poly1305 encryption, and the `example/` directory provides an example rendezvous server, writer, and reader.

## Features

- **End-to-end encryption (`encrypted_rwc`)**: Wraps any `io.ReadWriteCloser` using XChaCha20-Poly1305 with 24-byte random nonces, 64 KiB max segments, and monotonic 64-bit sequence numbers authenticated in the segment header.
- **Directional session keys**: `NewX25519EncryptedRWC` derives distinct send and receive keys from the X25519 keys via HKDF-SHA256, preventing reflection attacks.
- **Example relay & file transfer (`example/`)**: Minimal example rendezvous server, writer, and reader demonstrating out-of-band X25519 key exchange and encrypted file transfer.

## Requirements

- Go 1.27+

## Usage

### 1. Start the example server

```sh
go run ./example/server -port 8080
```

### 2. Run the example writer and reader

Writer (sender):
```sh
go run ./example/writer -server localhost:8080 -file ./send.bin
```

Reader (receiver):
```sh
go run ./example/reader -server localhost:8080 -file ./recv.bin
```

Each client prints its hex-encoded X25519 public key and prompts for the peer's public key. Exchange the public keys out-of-band and paste them into each prompt to establish the encrypted tunnel and transfer the file.

## Project Layout

- [encrypted_rwc/encrypted_rwc.go](encrypted_rwc/encrypted_rwc.go) — `EncryptedRWC` framing and directional key derivation
- [example/server/main.go](example/server/main.go) — Example TCP rendezvous relay server
- [example/writer/main.go](example/writer/main.go) — Example encrypted file sender
- [example/reader/main.go](example/reader/main.go) — Example encrypted file receiver
