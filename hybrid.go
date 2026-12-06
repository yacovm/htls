// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package hybrid

import (
	"crypto/tls"
	"fmt"
	"io"
	"sync"
)

const (
	// ekmLabel is the RFC 5705 exporter label the signed keying material is
	// derived with.
	ekmLabel = "EXPORTER-avalanchego-hybrid-tls"
	// ekmLength is the number of bytes of keying material that are signed.
	ekmLength = 32
)

// SignatureContext is the context string CryptoOps implementations should use
// for schemes that support one (such as ML-DSA), domain-separating these
// signatures from signatures made with the same key for other purposes.
const SignatureContext = "avalanchego-hybrid-tls"

// CryptoOps signs the session's exported keying material and verifies the
// peer's signature over it. PublicKeySize and SignatureSize are also used as
// the sizes expected from the peer.
type CryptoOps interface {
	Sign(message []byte) ([]byte, error)
	Verify(publicKey, message, signature []byte) error
	PublicKey() []byte
	SignatureSize() int
	PublicKeySize() int
}

// AuthenticatedConnection binds a signing key to a TLS session. Before any
// application bytes are read or written, each side transmits its public key
// followed by a signature over the session's exported keying material, and
// verifies the peer's. Both sides are expected to use the same public key and
// signature sizes.
type AuthenticatedConnection struct {
	*tls.Conn
	cryptoOps CryptoOps

	// sendOnce and receiveOnce send our signature and receive the peer's
	// exactly once, whichever of Read or Write comes first. Concurrent callers
	// block until it's done, and all get the same result.
	sendOnce    func() error
	receiveOnce func() error

	lock          sync.Mutex
	peerPublicKey []byte
}

// NewAuthenticatedConnection wraps [conn], signing and verifying with
// [cryptoOps].
func NewAuthenticatedConnection(conn *tls.Conn, cryptoOps CryptoOps) *AuthenticatedConnection {
	ac := &AuthenticatedConnection{
		Conn:      conn,
		cryptoOps: cryptoOps,
	}
	ac.sendOnce = sync.OnceValue(ac.sendSignature)
	ac.receiveOnce = sync.OnceValue(ac.receiveSignature)
	return ac
}

func (ac *AuthenticatedConnection) Read(p []byte) (n int, err error) {
	if err := ac.authenticate(); err != nil {
		return 0, err
	}
	return ac.Conn.Read(p)
}

func (ac *AuthenticatedConnection) Write(p []byte) (n int, err error) {
	if err := ac.authenticate(); err != nil {
		return 0, err
	}
	return ac.Conn.Write(p)
}

// authenticate sends our signature and then verifies the peer's, so no
// application bytes are exchanged with an unauthenticated peer. Both sides
// send before receiving, so they can't deadlock waiting for each other.
func (ac *AuthenticatedConnection) authenticate() error {
	if err := ac.sendOnce(); err != nil {
		return err
	}
	return ac.receiveOnce()
}

// PeerPublicKey returns the public key received from the peer, or nil if it
// hasn't been received and verified yet.
func (ac *AuthenticatedConnection) PeerPublicKey() []byte {
	ac.lock.Lock()
	defer ac.lock.Unlock()

	return ac.peerPublicKey
}

// exportKeyingMaterial returns the keying material that both sides of the
// session sign.
func exportKeyingMaterial(conn *tls.Conn) ([]byte, error) {
	state := conn.ConnectionState()
	return state.ExportKeyingMaterial(ekmLabel, nil, ekmLength)
}

func (ac *AuthenticatedConnection) sendSignature() error {
	// Exporting keying material requires the handshake to have completed.
	if err := ac.Conn.Handshake(); err != nil {
		return err
	}
	if ac.Conn.ConnectionState().Version != tls.VersionTLS13 {
		return fmt.Errorf("authenticated connection requires TLS 1.3")
	}

	ekm, err := exportKeyingMaterial(ac.Conn)
	if err != nil {
		return fmt.Errorf("failed to export keying material: %w", err)
	}

	signature, err := ac.cryptoOps.Sign(ekm)
	if err != nil {
		return fmt.Errorf("failed to sign keying material: %w", err)
	}
	if len(signature) != ac.cryptoOps.SignatureSize() {
		return fmt.Errorf("CryptoOps produced a %d byte signature, expected %d", len(signature), ac.cryptoOps.SignatureSize())
	}

	publicKey := ac.cryptoOps.PublicKey()
	if len(publicKey) != ac.cryptoOps.PublicKeySize() {
		return fmt.Errorf("CryptoOps has a %d byte public key, expected %d", len(publicKey), ac.cryptoOps.PublicKeySize())
	}

	msg := make([]byte, 0, len(publicKey)+len(signature))
	msg = append(msg, publicKey...)
	msg = append(msg, signature...)

	_, err = ac.Conn.Write(msg)
	return err
}

// receiveSignature is only called after sendSignature succeeded, so the
// handshake has completed.
func (ac *AuthenticatedConnection) receiveSignature() error {
	publicKeySize := ac.cryptoOps.PublicKeySize()
	msg := make([]byte, publicKeySize+ac.cryptoOps.SignatureSize())
	if _, err := io.ReadFull(ac.Conn, msg); err != nil {
		return err
	}
	publicKey := msg[:publicKeySize:publicKeySize]
	signature := msg[publicKeySize:]

	ekm, err := exportKeyingMaterial(ac.Conn)
	if err != nil {
		return fmt.Errorf("failed to export keying material: %w", err)
	}

	if err := ac.cryptoOps.Verify(publicKey, ekm, signature); err != nil {
		return fmt.Errorf("failed to verify peer signature: %w", err)
	}

	ac.lock.Lock()
	defer ac.lock.Unlock()
	ac.peerPublicKey = publicKey
	return nil
}
