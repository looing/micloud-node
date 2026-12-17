package relay

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"
)

// A reserved tunnel carries exactly one client. It never shares a byte stream
// or an authenticated source address with a previous user.
const reserve byte = 3
const idleLife = 30 * time.Second

type idleTunnel struct {
	net.Conn
	expires time.Time
}

func (rt *route) openIdle() (idleTunnel, error) {
	c, err := rt.dial(reserve, netip.IPv6Unspecified())
	if err != nil {
		return idleTunnel{}, err
	}
	stop := context.AfterFunc(rt.ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	var ack [1]byte
	if _, err = io.ReadFull(c, ack[:]); err != nil || ack[0] != reserve {
		c.Close()
		return idleTunnel{}, errAuth
	}
	expires := time.Now().Add(idleLife)
	c.SetDeadline(expires)
	return idleTunnel{c, expires}, nil
}

func (rt *route) fillPool() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer func() {
		for {
			select {
			case c := <-rt.idle:
				c.Close()
			default:
				return
			}
		}
	}()
	backoff := time.Second
	for rt.ctx.Err() == nil {
		if len(rt.idle) < cap(rt.idle) && len(rt.active) < cap(rt.active)*3/4 {
			c, err := rt.openIdle()
			if err != nil {
				select {
				case <-rt.ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(30*time.Second, backoff*2)
				continue
			}
			backoff = time.Second
			rt.idle <- c
			continue
		}
		select {
		case <-rt.ctx.Done():
			return
		case <-rt.refill:
		case now := <-ticker.C:
			for n := len(rt.idle); n > 0; n-- {
				select {
				case c := <-rt.idle:
					if now.Before(c.expires) {
						rt.idle <- c
					} else {
						c.Close()
					}
				default:
				}
			}
		}
	}
}

func (rt *route) streamConn(source netip.Addr) (net.Conn, error) {
	select {
	case c := <-rt.idle:
		select {
		case rt.refill <- struct{}{}:
		default:
		}
		if time.Now().Before(c.expires) {
			ip := source.As16()
			c.SetDeadline(time.Now().Add(handshakeTimeout))
			stop := context.AfterFunc(rt.ctx, func() { c.Close() })
			_, err := c.Write(ip[:])
			var ack [1]byte
			if err == nil {
				_, err = io.ReadFull(c, ack[:])
			}
			stop()
			if err == nil && ack[0] == stream {
				c.SetDeadline(time.Time{})
				return c.Conn, nil
			}
		}
		c.Close()
	default:
	}
	// No user data has been sent. A cold connection is always safe here.
	return rt.dial(stream, source)
}

func (rt *route) activate(c net.Conn, source []byte) bool {
	select {
	case rt.reserved <- struct{}{}:
	default:
		return false
	}
	defer func() { <-rt.reserved }()
	c.SetDeadline(time.Now().Add(idleLife + handshakeTimeout))
	if _, err := c.Write([]byte{reserve}); err != nil {
		return false
	}
	if _, err := io.ReadFull(c, source); err != nil {
		return false
	}
	_, err := c.Write([]byte{stream})
	return err == nil
}
