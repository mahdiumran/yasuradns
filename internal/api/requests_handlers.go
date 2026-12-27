package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/helper"
	"yasuradns/internal/httpx"
)

const (
	reqRingCap  = 2000 // in-memory query-log lines kept
	reqPollTTL  = time.Second
	reqBacklog  = 100 // lines replayed to a new stream
	reqDisabled = "query_streaming_disabled"
)

// queryLine is one parsed Unbound log-queries line. Raw is set only when the
// line did not parse (best-effort), so nothing is silently dropped.
type queryLine struct {
	Seq    int64  `json:"seq"`
	TS     string `json:"ts,omitempty"`
	Client string `json:"client,omitempty"`
	Name   string `json:"name,omitempty"`
	Type   string `json:"type,omitempty"`
	Class  string `json:"class,omitempty"`
	Raw    string `json:"raw,omitempty"`
}

// `[1703242800] unbound[1234:0] info: 192.0.2.10 example.com. A IN`
var queryLineRE = regexp.MustCompile(`^\[(\d+)\]\s+\S+\s+info:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)`)

func parseQueryLine(raw string) queryLine {
	m := queryLineRE.FindStringSubmatch(raw)
	if m == nil {
		return queryLine{Raw: raw}
	}
	ts, _ := strconv.ParseInt(m[1], 10, 64)
	return queryLine{TS: time.Unix(ts, 0).UTC().Format(time.RFC3339), Client: m[2], Name: strings.TrimSuffix(m[3], "."), Type: m[4], Class: m[5]}
}

// reqLog is the bounded ring buffer fed by polling the helper's requests.tail.
type reqLog struct {
	mu       sync.Mutex
	ring     []queryLine
	seq      int64
	offset   int64
	inode    uint64
	polledAt time.Time
	rotated  int
	missing  bool
	err      error
	started  bool
}

// poll advances the buffer at most once per reqPollTTL, shared by all streams.
func (s *Server) pollRequestLog(ctx context.Context) error {
	l := &s.reqs
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.polledAt.IsZero() && s.now().Sub(l.polledAt) < reqPollTTL {
		return l.err
	}
	l.polledAt = s.now()
	if s.Helper == nil {
		l.err = &helper.RemoteError{Code: "helper_unavailable", Message: "helper tidak tersedia"}
		return l.err
	}
	in := helper.RequestsTailInput{Offset: l.offset, Inode: l.inode}
	if !l.started {
		in.Offset = -1
	}
	var res helper.RequestsTailResult
	if l.err = s.Helper.Call(ctx, helper.OpRequestsTail, in, &res); l.err != nil {
		return l.err
	}
	l.started, l.missing = true, res.Missing
	if res.Reset {
		l.rotated++
	}
	l.offset, l.inode = res.Offset, res.Inode
	for _, raw := range res.Lines {
		l.seq++
		q := parseQueryLine(raw)
		q.Seq = l.seq
		l.ring = append(l.ring, q)
	}
	if len(l.ring) > reqRingCap { // copy so the old backing array is released
		l.ring = append([]queryLine(nil), l.ring[len(l.ring)-reqRingCap:]...)
	}
	return nil
}

// since returns lines with Seq > after; after<0 means "the last reqBacklog".
func (l *reqLog) since(after int64) (out []queryLine, head int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	head = l.seq
	if after < 0 {
		after = max(l.seq-reqBacklog, 0)
	}
	for _, q := range l.ring {
		if q.Seq > after {
			out = append(out, q)
		}
	}
	return out, head
}

type streamingState struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// streamingState reads the APPLIED configuration: the log only exists once the
// draft with query_streaming_enabled=yes has been applied.
func (s *Server) streamingState(ctx context.Context) streamingState {
	st, _, _, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		return streamingState{Reason: "config_unavailable", Message: err.Error()}
	}
	if !strings.EqualFold(strings.TrimSpace(st.Settings["query_streaming_enabled"]), "yes") {
		return streamingState{Reason: reqDisabled, Message: "log query DNS nonaktif; aktifkan opsi Log query DNS di Opsi lalu terapkan konfigurasi (menambah beban I/O Unbound)"}
	}
	return streamingState{Enabled: true}
}

// GET /api/requests/snapshot
func (s *Server) handleRequestsSnapshot(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	snap, err := s.liveClients(r.Context())
	out := map[string]any{"collected_at": s.now().UTC().Format(time.RFC3339), "streaming": s.streamingState(r.Context()),
		"unbound_ok": err == nil, "degraded": asDegraded(err), "requests": []any{}}
	if err == nil {
		out["requests"] = snap.Requests
	}
	httpx.WriteData(w, http.StatusOK, out, nil)
}

// GET /api/requests/stream (SSE). Events: `status` {enabled,reason,message},
// `query` (id: seq), `degraded`, `ping`. When disabled the stream stays open
// (so EventSource does not reconnect-loop) and sends only `status` + `ping`.
func (s *Server) handleRequestsStream(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "streaming tidak didukung")
		return
	}
	ctx := r.Context()
	httpx.SSEHeaders(w)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	emit := func(id int64, event string, v any) {
		b, _ := json.Marshal(v)
		if id > 0 {
			fmt.Fprintf(w, "id: %d\n", id)
		}
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		flusher.Flush()
	}
	tickD, hbD := s.streamIntervals()
	tick, hb := time.NewTicker(tickD), time.NewTicker(hbD)
	defer tick.Stop()
	defer hb.Stop()

	after := int64(-1)
	if v, err := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64); err == nil && v >= 0 {
		after = v
	}
	var lastStatus, lastDegraded string
	step := func() {
		stt := s.streamingState(ctx)
		if key := fmt.Sprint(stt); key != lastStatus {
			lastStatus = key
			emit(0, "status", stt)
		}
		if !stt.Enabled {
			return
		}
		if err := s.pollRequestLog(ctx); err != nil {
			if d := asDegraded(err); d.Reason+d.Message != lastDegraded {
				lastDegraded = d.Reason + d.Message
				emit(0, "degraded", d)
			}
			return
		}
		s.reqs.mu.Lock()
		missing := s.reqs.missing
		s.reqs.mu.Unlock()
		if missing { // enabled but the log is not there yet (config not reloaded?)
			if lastDegraded != "query_log_missing" {
				lastDegraded = "query_log_missing"
				emit(0, "degraded", degradedInfo{Reason: "query_log_missing", Message: "berkas log query belum ada; pastikan konfigurasi sudah diterapkan dan Unbound dimulai ulang"})
			}
			return
		}
		lastDegraded = ""
		lines, head := s.reqs.since(after)
		for _, q := range lines {
			emit(q.Seq, "query", q)
		}
		after = head
	}
	step()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			step()
		case <-hb.C:
			emit(0, "ping", map[string]any{})
		}
	}
}
