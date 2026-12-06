// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package hybrid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type peer struct {
	cert         tls.Certificate
	mldsaPubKey  *mldsa.PublicKey
	mldsaPrivKey *mldsa.PrivateKey
}

func newPeer(t *testing.T, commonName string, usage x509.ExtKeyUsage) *peer {
	pk, sk := newMLDSAKeyPair(t)
	return &peer{
		cert:         newSelfSignedCert(t, commonName, usage),
		mldsaPubKey:  pk,
		mldsaPrivKey: sk,
	}
}

// listen starts a [Server] for [p] on a localhost port.
func (p *peer) listen(t *testing.T) *Server {
	server := &Server{
		Certificate: p.cert,
		CryptoOps:   mldsaCryptoOps{p.mldsaPrivKey},
	}
	require.NoError(t, server.Listen("127.0.0.1:0"))
	t.Cleanup(func() { _ = server.Close() })
	return server
}

// dial connects [p] to [address].
func (p *peer) dial(t *testing.T, address string) *AuthenticatedConnection {
	dialer := &Dialer{
		Certificate: p.cert,
		CryptoOps:   mldsaCryptoOps{p.mldsaPrivKey},
		Timeout:     5 * time.Second,
	}
	conn, err := dialer.Dial(address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// acceptAndEcho accepts a single connection and echoes back the first 5 bytes
// it reads.
func acceptAndEcho(server *Server) (*AuthenticatedConnection, error) {
	conn, err := server.Accept()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	buff := make([]byte, 5)
	if _, err := io.ReadFull(conn, buff); err != nil {
		return nil, err
	}
	if _, err := conn.Write(buff); err != nil {
		return nil, err
	}
	return conn, nil
}

var mldsaOpts = &mldsa.Options{Context: SignatureContext}

// mldsaCryptoOps adapts an ML-DSA private key to [CryptoOps].
type mldsaCryptoOps struct {
	sk *mldsa.PrivateKey
}

func (s mldsaCryptoOps) Sign(message []byte) ([]byte, error) {
	return s.sk.Sign(nil, message, mldsaOpts)
}

func (s mldsaCryptoOps) Verify(publicKey, message, signature []byte) error {
	pk, err := mldsa.NewPublicKey(s.sk.PublicKey().Parameters(), publicKey)
	if err != nil {
		return err
	}
	return mldsa.Verify(pk, message, signature, mldsaOpts)
}

func (s mldsaCryptoOps) PublicKey() []byte {
	return s.sk.PublicKey().Bytes()
}

func (s mldsaCryptoOps) SignatureSize() int {
	return s.sk.PublicKey().Parameters().SignatureSize()
}

func (s mldsaCryptoOps) PublicKeySize() int {
	return s.sk.PublicKey().Parameters().PublicKeySize()
}

func newMLDSAKeyPair(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return sk.PublicKey(), sk
}

func newSelfSignedCert(t *testing.T, commonName string, usage x509.ExtKeyUsage) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

func TestHybridTLS(t *testing.T) {
	require := require.New(t)

	server := newPeer(t, "server", x509.ExtKeyUsageServerAuth)
	client := newPeer(t, "client", x509.ExtKeyUsageClientAuth)

	listener := server.listen(t)

	type acceptResult struct {
		pk  []byte
		err error
	}
	serverConnAcceptResult := make(chan acceptResult, 1)
	go func() {
		conn, err := acceptAndEcho(listener)
		serverConnAcceptResult <- acceptResult{pk: conn.PeerPublicKey(), err: err}
	}()

	conn := client.dial(t, listener.Addr().String())

	msg := []byte("hello")
	_, err := conn.Write(msg)
	require.NoError(err)

	reply := make([]byte, len(msg))
	_, err = io.ReadFull(conn, reply)
	require.NoError(err)

	serverConnection := <-serverConnAcceptResult
	require.NoError(serverConnection.err)
	require.Equal(client.mldsaPubKey.Bytes(), serverConnection.pk)
	require.Equal(server.mldsaPubKey.Bytes(), conn.PeerPublicKey())
	require.Equal(msg, reply)
}

// wrongMessageCryptoOps signs something other than the keying material, so its
// signatures don't verify.
type wrongMessageCryptoOps struct {
	mldsaCryptoOps
}

func (s wrongMessageCryptoOps) Sign(message []byte) ([]byte, error) {
	return s.mldsaCryptoOps.Sign(append([]byte("wrong"), message...))
}

func TestHybridTLSRejectsInvalidSignature(t *testing.T) {
	require := require.New(t)

	server := newPeer(t, "server", x509.ExtKeyUsageServerAuth)
	client := newPeer(t, "client", x509.ExtKeyUsageClientAuth)

	listener := server.listen(t)

	accepted := make(chan error, 1)
	go func() {
		_, err := acceptAndEcho(listener)
		accepted <- err
	}()

	conn := client.dial(t, listener.Addr().String())
	conn = NewAuthenticatedConnection(conn.Conn, wrongMessageCryptoOps{mldsaCryptoOps{client.mldsaPrivKey}})

	// The server rejects the signature and closes the connection, so whether
	// the write itself succeeds depends on timing.
	_, _ = conn.Write([]byte("hello"))

	err := <-accepted
	require.ErrorContains(err, "failed to verify peer signature")
}
