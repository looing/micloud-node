package xray

import (
	"context"
	"github.com/looing/micloud-node/internal/model"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/time/rate"
	"time"
)

// Publish one complete snapshot. Concurrent requests never see a transient
// empty map during a sync. Service buckets are shared across connections.
func (d *LimitDispatcher) updateBandwidth(users []model.UserSpec, lookup func(string) *rate.Limiter) {
	limits := make(map[string]*rate.Limiter)
	for _, u := range users {
		var l *rate.Limiter
		if lookup != nil {
			l = lookup(u.UUID)
		} else if u.SpeedLimit > 0 {
			bps := int64(u.SpeedLimit) * 1000000 / 8
			l = rate.NewLimiter(rate.Limit(bps), int(bps))
		}
		if l != nil {
			limits[userEmail(u.ID)] = l
		}
	}
	d.limits.Store(&limits)
}
func (d *LimitDispatcher) limiter(email string) *rate.Limiter {
	if m := d.limits.Load(); m != nil {
		return (*m)[email]
	}
	return nil
}

// Intercept only the outbound side, after the core's native stats and
// sniffing. Never replace the concrete pipe reader returned to mux/XUDP.
type limitedOutbounds struct {
	outbound.Manager
	d *LimitDispatcher
}

func (o limitedOutbounds) wrap(h outbound.Handler) outbound.Handler {
	if h == nil {
		return nil
	}
	return limitedHandler{h, o.d}
}
func (o limitedOutbounds) GetHandler(tag string) outbound.Handler {
	return o.wrap(o.Manager.GetHandler(tag))
}
func (o limitedOutbounds) GetDefaultHandler() outbound.Handler {
	return o.wrap(o.Manager.GetDefaultHandler())
}

type limitedHandler struct {
	outbound.Handler
	d *LimitDispatcher
}

func (h limitedHandler) Dispatch(ctx context.Context, link *buf.Link) {
	if in := session.InboundFromContext(ctx); in != nil && in.User != nil {
		if l := h.d.limiter(in.User.Email); l != nil {
			b := budget{ctx, l}
			copyLink := *link
			r := &limitedReader{link.Reader, b}
			if tr, ok := link.Reader.(buf.TimeoutReader); ok {
				copyLink.Reader = &timedReader{r, tr}
			} else {
				copyLink.Reader = r
			}
			copyLink.Writer = &limitedWriter{link.Writer, b}
			link = &copyLink
		}
	}
	h.Handler.Dispatch(ctx, link)
}

type budget struct {
	ctx context.Context
	lim *rate.Limiter
}

func (b budget) wait(m buf.MultiBuffer) error {
	for n := int(m.Len()); n > 0; {
		size := min(n, b.lim.Burst())
		if size <= 0 {
			return context.Canceled
		}
		if err := b.lim.WaitN(b.ctx, size); err != nil {
			return err
		}
		n -= size
	}
	return nil
}

type limitedWriter struct {
	buf.Writer
	budget
}

func (w *limitedWriter) WriteMultiBuffer(m buf.MultiBuffer) error {
	if err := w.wait(m); err != nil {
		buf.ReleaseMulti(m)
		return err
	}
	return w.Writer.WriteMultiBuffer(m)
}
func (w *limitedWriter) Close() error { return common.Close(w.Writer) }
func (w *limitedWriter) Interrupt()   { common.Interrupt(w.Writer) }

type limitedReader struct {
	buf.Reader
	budget
}

func (r *limitedReader) take(m buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if waitErr := r.wait(m); waitErr != nil {
		buf.ReleaseMulti(m)
		return nil, waitErr
	}
	return m, err
}
func (r *limitedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.take(r.Reader.ReadMultiBuffer())
}
func (r *limitedReader) Interrupt()   { common.Interrupt(r.Reader) }
func (r *limitedReader) Close() error { return common.Close(r.Reader) }

type timedReader struct {
	*limitedReader
	tr buf.TimeoutReader
}

func (r *timedReader) ReadMultiBufferTimeout(t time.Duration) (buf.MultiBuffer, error) {
	return r.take(r.tr.ReadMultiBufferTimeout(t))
}
