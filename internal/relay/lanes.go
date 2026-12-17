package relay

import (
	"hash/maphash"
	"net/netip"
	"time"
)

// Stable routing keeps one client's packets on one QUIC/UDP association.
// Each lane has its own connection, reconnect loop and bounded backlog.
type udpJob struct {
	src    netip.AddrPort
	data   []byte
	small  *[1600]byte
	queued time.Time
}

func (j udpJob) release() {
	if j.small != nil {
		wireBuffers.Put(j.small)
	}
}
func (rt *route) entryUDP() {
	if rt.rule.Lanes <= 1 {
		rt.runLane(nil)
		return
	}
	lanes := make([]chan udpJob, rt.rule.Lanes)
	for i := range lanes {
		lane := make(chan udpJob, 64)
		lanes[i] = lane
		rt.wg.Go(func() { rt.runLane(lane) })
	}
	seed := maphash.MakeSeed()
	buf := udpBuffers.Get().(*[maxPacket]byte)
	defer udpBuffers.Put(buf)
	for rt.ctx.Err() == nil {
		n, src, err := rt.udp.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			rt.cancel()
			return
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		job := udpJob{src: src, queued: time.Now()}
		if n <= 1600 {
			job.small = wireBuffers.Get().(*[1600]byte)
			job.data = job.small[:n]
			copy(job.data, buf[:n])
		} else {
			job.data = append([]byte(nil), buf[:n]...)
		}
		lane := lanes[maphash.Comparable(seed, src)%uint64(len(lanes))]
		select {
		case lane <- job:
		default:
			job.release()
			rt.stats.dropped.Add(1)
		}
	}
}

func (rt *route) sendLane(c packetLink, lane <-chan udpJob, send func(netip.AddrPort, []byte) error) {
	if lane == nil {
		buf := udpBuffers.Get().(*[maxPacket]byte)
		defer udpBuffers.Put(buf)
		for rt.ctx.Err() == nil && c.Context().Err() == nil {
			rt.udp.SetReadDeadline(time.Now().Add(time.Second))
			n, src, err := rt.udp.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
					continue
				}
				rt.cancel()
				return
			}
			if send(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), buf[:n]) != nil {
				return
			}
		}
		return
	}
	for {
		select {
		case <-rt.ctx.Done():
			return
		case <-c.Context().Done():
			return
		case job := <-lane:
			if time.Since(job.queued) > 2*time.Second {
				job.release()
				rt.stats.dropped.Add(1)
				continue
			}
			err := send(job.src, job.data)
			job.release()
			if err != nil {
				return
			}
		}
	}
}
