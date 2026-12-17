package relay

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"sync"
)

// Authenticated plaintext: each route has a distinct key. Both endpoints
// contribute fresh randomness. Never negotiate or fall back to this mode.
const tagSize = 16
const blockSize = 32 * 1024

var errAuth = errors.New("invalid relay authentication")
var frameBuffers = sync.Pool{New: func() any { return new([2 + blockSize + tagSize]byte) }}
var streamBuffers = sync.Pool{New: func() any { return new([blockSize]byte) }}

func derive(key []byte, label string, context []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("micloud/plain/v1/" + label + "\x00"))
	h.Write(context)
	return h.Sum(nil)
}

type signer struct {
	mac     hash.Hash
	seq     uint64
	digest  [32]byte
	counter [8]byte
}

func newSigner(key []byte) signer { return signer{mac: hmac.New(sha256.New, key)} }
func (s *signer) tag(p []byte) []byte {
	s.seq++
	binary.BigEndian.PutUint64(s.counter[:], s.seq)
	s.mac.Reset()
	s.mac.Write(s.counter[:])
	s.mac.Write(p)
	return s.mac.Sum(s.digest[:0])[:tagSize]
}

// Exactly one reader and one writer. A zero-length authenticated record
// signals FIN; a missing or truncated record is not a clean half-close.
type authConn struct {
	net.Conn
	rx, tx  signer
	session []byte
	rest    []byte
	scratch []byte
	eof     bool
}

func authenticate(c net.Conn, key []byte, server bool) (*authConn, error) {
	var nonces [64]byte
	var proof [32]byte
	if server {
		if _, e := io.ReadFull(c, nonces[:32]); e != nil {
			return nil, e
		}
		rand.Read(nonces[32:])
		if _, e := c.Write(append(nonces[32:64:64], derive(key, "server", nonces[:])...)); e != nil {
			return nil, e
		}
		if _, e := io.ReadFull(c, proof[:]); e != nil {
			return nil, e
		}
		if !hmac.Equal(proof[:], derive(key, "client", nonces[:])) {
			return nil, errAuth
		}
	} else {
		rand.Read(nonces[:32])
		if _, e := c.Write(nonces[:32]); e != nil {
			return nil, e
		}
		if _, e := io.ReadFull(c, nonces[32:]); e != nil {
			return nil, e
		}
		if _, e := io.ReadFull(c, proof[:]); e != nil {
			return nil, e
		}
		if !hmac.Equal(proof[:], derive(key, "server", nonces[:])) {
			return nil, errAuth
		}
		if _, e := c.Write(derive(key, "client", nonces[:])); e != nil {
			return nil, e
		}
	}
	session := derive(key, "session", nonces[:])
	tx, rx := derive(session, "tcp-up", nil), derive(session, "tcp-down", nil)
	if server {
		tx, rx = rx, tx
	}
	return &authConn{Conn: c, rx: newSigner(rx), tx: newSigner(tx), session: session}, nil
}

func (c *authConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.eof {
		return 0, io.EOF
	}
	if len(c.rest) > 0 {
		n := copy(p, c.rest)
		c.rest = c.rest[n:]
		return n, nil
	}
	var hdr [2]byte
	if _, e := io.ReadFull(c.Conn, hdr[:]); e != nil {
		if e == io.EOF {
			e = io.ErrUnexpectedEOF
		}
		return 0, e
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size > blockSize {
		return 0, errAuth
	}
	b := frameBuffers.Get().(*[2 + blockSize + tagSize]byte)
	defer frameBuffers.Put(b)
	copy(b[:2], hdr[:])
	if _, e := io.ReadFull(c.Conn, b[2:2+size+tagSize]); e != nil {
		return 0, io.ErrUnexpectedEOF
	}
	if !hmac.Equal(c.rx.tag(b[:2+size]), b[2+size:2+size+tagSize]) {
		return 0, errAuth
	}
	if size == 0 {
		c.eof = true
		return 0, io.EOF
	}
	n := copy(p, b[2:2+size])
	if n < size {
		c.scratch = append(c.scratch[:0], b[2+n:2+size]...)
		c.rest = c.scratch
	}
	return n, nil
}
func (c *authConn) record(p []byte) error {
	b := frameBuffers.Get().(*[2 + blockSize + tagSize]byte)
	defer frameBuffers.Put(b)
	binary.BigEndian.PutUint16(b[:2], uint16(len(p)))
	end := 2 + copy(b[2:], p)
	copy(b[end:], c.tx.tag(b[:end]))
	n, err := c.Conn.Write(b[:end+tagSize])
	if err == nil && n != end+tagSize {
		return io.ErrShortWrite
	}
	return err
}
func (c *authConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(blockSize, len(p))
		if err := c.record(p[:n]); err != nil {
			return written, err
		}
		p = p[n:]
		written += n
	}
	return written, nil
}
func (c *authConn) CloseWrite() error {
	if err := c.record(nil); err != nil {
		return err
	}
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}
