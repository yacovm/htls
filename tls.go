// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package hybrid

import (
	"crypto/tls"
	"net"
	"time"
)

// curvePreferences restricts the key exchange to a hybrid post-quantum one, so
// the session keys the ML-DSA signatures are bound to resist quantum attacks.
var curvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}

// Dialer dials TLS 1.3 connections and wraps them in [AuthenticatedConnection].
//
// Certificate chains aren't verified: peers present self-signed certificates,
// and are expected to be identified by their certificate or
// [AuthenticatedConnection.PeerPublicKey].
type Dialer struct {
	// Certificate is presented to the server for client authentication.
	Certificate tls.Certificate
	// CryptoOps signs and verifies the keying material of each connection.
	CryptoOps CryptoOps
	// LocalAddr is the local address to dial from. If nil, one is chosen
	// automatically.
	LocalAddr net.Addr
	// Timeout bounds dialing and the TLS handshake. If zero, there's no
	// timeout.
	Timeout time.Duration
}

// Dial connects to [address] and completes the TLS handshake.
func (d *Dialer) Dial(address string) (*AuthenticatedConnection, error) {
	dialer := &net.Dialer{
		LocalAddr: d.LocalAddr,
		Timeout:   d.Timeout,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
		Certificates:       []tls.Certificate{d.Certificate},
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curvePreferences,
	})
	if err != nil {
		return nil, err
	}
	return NewAuthenticatedConnection(conn, d.CryptoOps), nil
}

// Server accepts TLS 1.3 connections, requiring a client certificate, and
// wraps them in [AuthenticatedConnection].
//
// Certificate chains aren't verified: peers present self-signed certificates,
// and are expected to be identified by their certificate or
// [AuthenticatedConnection.PeerPublicKey].
type Server struct {
	// Certificate is presented to clients.
	Certificate tls.Certificate
	// CryptoOps signs and verifies the keying material of each connection.
	CryptoOps CryptoOps

	listener net.Listener
}

// Listen binds the server to [address].
func (s *Server) Listen(address string) error {
	listener, err := tls.Listen("tcp", address, &tls.Config{
		Certificates:       []tls.Certificate{s.Certificate},
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curvePreferences,
	})
	if err != nil {
		return err
	}
	s.listener = listener
	return nil
}

// Addr returns the address the server is bound to.
func (s *Server) Addr() net.Addr {
	return s.listener.Addr()
}

// Accept waits for the next connection and completes its TLS handshake.
func (s *Server) Accept() (*AuthenticatedConnection, error) {
	conn, err := s.listener.Accept()
	if err != nil {
		return nil, err
	}

	tlsConn := conn.(*tls.Conn)
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return NewAuthenticatedConnection(tlsConn, s.CryptoOps), nil
}

// Close stops the server from accepting connections. Already accepted
// connections stay open.
func (s *Server) Close() error {
	return s.listener.Close()
}
