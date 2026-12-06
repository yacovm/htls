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

// AuthenticatedConnection binds a signing key to a TLS session. Before the
// first application bytes in each direction, the sender transmits its public
// key followed by a signature over the session's exported keying material. Both
// sides are expected to use the same public key and signature sizes. The
// peer's signature is verified before any of its application bytes are read.
type AuthenticatedConnection struct {
	*tls.Conn
	cryptoOps CryptoOps

	peerPublicKey []byte

	lock        sync.Mutex
	sentMsg     bool
	receivedMsg bool
	// receiveErr is set if the peer's message couldn't be read or verified, so
	// later reads fail rather than treat application bytes as a signature.
	receiveErr error
}

// NewAuthenticatedConnection wraps [conn], signing and verifying with
// [cryptoOps].
func NewAuthenticatedConnection(conn *tls.Conn, cryptoOps CryptoOps) *AuthenticatedConnection {
	return &AuthenticatedConnection{
		Conn:      conn,
		cryptoOps: cryptoOps,
	}
}

func (ac *AuthenticatedConnection) Read(p []byte) (n int, err error) {
	if ac.Conn.ConnectionState().Version != tls.VersionTLS13 {
		return 0, fmt.Errorf("authenticated connection requires TLS 1.3")
	}
	if err := ac.receiveSignature(); err != nil {
		return 0, err
	}
	return ac.Conn.Read(p)
}

func (ac *AuthenticatedConnection) Write(p []byte) (n int, err error) {
	if ac.Conn.ConnectionState().Version != tls.VersionTLS13 {
		return 0, fmt.Errorf("authenticated connection requires TLS 1.3")
	}

	if err := ac.sendSignature(); err != nil {
		return 0, err
	}
	return ac.Conn.Write(p)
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
	ac.lock.Lock()
	if ac.sentMsg {
		ac.lock.Unlock()
		return nil
	}
	ac.lock.Unlock()

	// Exporting keying material requires the handshake to have completed.
	if err := ac.Conn.Handshake(); err != nil {
		return err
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

	if _, err := ac.Conn.Write(msg); err != nil {
		return err
	}

	ac.lock.Lock()
	defer ac.lock.Unlock()
	ac.sentMsg = true
	return nil
}

func (ac *AuthenticatedConnection) receiveSignature() error {
	ac.lock.Lock()
	if ac.receivedMsg || ac.receiveErr != nil {
		ac.lock.Unlock()
		return ac.receiveErr
	}
	ac.lock.Unlock()

	publicKeySize := ac.cryptoOps.PublicKeySize()
	msg := make([]byte, publicKeySize+ac.cryptoOps.SignatureSize())
	if _, err := io.ReadFull(ac.Conn, msg); err != nil {
		return ac.setReceiveErr(err)
	}
	publicKey := msg[:publicKeySize:publicKeySize]
	signature := msg[publicKeySize:]

	// Reading the peer's message completes the handshake, so the keying
	// material can be exported.
	ekm, err := exportKeyingMaterial(ac.Conn)
	if err != nil {
		return ac.setReceiveErr(fmt.Errorf("failed to export keying material: %w", err))
	}

	if err := ac.cryptoOps.Verify(publicKey, ekm, signature); err != nil {
		return ac.setReceiveErr(fmt.Errorf("failed to verify peer signature: %w", err))
	}

	ac.lock.Lock()
	defer ac.lock.Unlock()
	ac.peerPublicKey = publicKey
	ac.receivedMsg = true
	return nil
}

// setReceiveErr records [err] so later reads fail with it, and returns it.
func (ac *AuthenticatedConnection) setReceiveErr(err error) error {
	ac.lock.Lock()
	defer ac.lock.Unlock()
	ac.receiveErr = err
	return err
}
