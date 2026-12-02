package capture

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultCapacity = 500
	maxStoredBody   = 512 * 1024 // 512 KB per body snapshot in memory
)

// Record represents a captured HTTP/HTTPS transaction (or bypassed CONNECT tunnel).
type Record struct {
	ID            int64     `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	Method        string    `json:"method"`
	Scheme        string    `json:"scheme"`
	Host          string    `json:"host"`
	URL           string    `json:"url"`
	StatusCode    int       `json:"statusCode"`
	DurationMs    int64     `json:"durationMs"`
	ContentType   string    `json:"contentType"`
	MitM          bool      `json:"mitm"`
	Tunneled      bool      `json:"tunneled"`
	Modified      bool      `json:"modified"`
	MatchedRules  []string  `json:"matchedRules"`
	ScriptLogs    []string  `json:"scriptLogs,omitempty"`
	Error         string    `json:"error,omitempty"`
	ResponseSize  int       `json:"responseSize"`
	OrigReqURL    string    `json:"origReqUrl,omitempty"`
	OrigReqHdrs   http.Header `json:"origReqHeaders,omitempty"`
	ModReqHdrs    http.Header `json:"modReqHeaders,omitempty"`
	OrigReqBody   string    `json:"origReqBody,omitempty"`
	ModReqBody    string    `json:"modReqBody,omitempty"`
	OrigResHdrs   http.Header `json:"origResHeaders,omitempty"`
	ModResHdrs    http.Header `json:"modResHeaders,omitempty"`
	OrigResBody   string    `json:"origResBody,omitempty"`
	ModResBody    string    `json:"modResBody,omitempty"`
	BodyBinary    bool      `json:"bodyBinary,omitempty"`
	BodyTruncated bool      `json:"bodyTruncated,omitempty"`
}

// Summary is the lightweight projection sent over SSE and list endpoints.
type Summary struct {
	ID           int64     `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	Method       string    `json:"method"`
	Scheme       string    `json:"scheme"`
	Host         string    `json:"host"`
	URL          string    `json:"url"`
	StatusCode   int       `json:"statusCode"`
	DurationMs   int64     `json:"durationMs"`
	ContentType  string    `json:"contentType"`
	MitM         bool      `json:"mitm"`
	Tunneled     bool      `json:"tunneled"`
	Modified     bool      `json:"modified"`
	MatchedRules []string  `json:"matchedRules"`
	ResponseSize int       `json:"responseSize"`
	Error        string    `json:"error,omitempty"`
}

func (r *Record) ToSummary() Summary {
	return Summary{
		ID:           r.ID,
		Timestamp:    r.Timestamp,
		Method:       r.Method,
		Scheme:       r.Scheme,
		Host:         r.Host,
		URL:          r.URL,
		StatusCode:   r.StatusCode,
		DurationMs:   r.DurationMs,
		ContentType:  r.ContentType,
		MitM:         r.MitM,
		Tunneled:     r.Tunneled,
		Modified:     r.Modified,
		MatchedRules: r.MatchedRules,
		ResponseSize: r.ResponseSize,
		Error:        r.Error,
	}
}

// Stats reports aggregate runtime counters.
type Stats struct {
	TotalRequests    int64 `json:"totalRequests"`
	MitMRequests     int64 `json:"mitmRequests"`
	ModifiedRequests int64 `json:"modifiedRequests"`
	StoredRecords    int   `json:"storedRecords"`
}

// Store is a thread-safe ring buffer of captured traffic records with SSE pub-sub.
type Store struct {
	mu       sync.RWMutex
	capacity int
	records  []*Record
	byID     map[int64]*Record
	nextID   atomic.Int64

	totalCount    atomic.Int64
	mitmCount     atomic.Int64
	modifiedCount atomic.Int64

	subMu sync.Mutex
	subs  map[chan Summary]struct{}
}

func NewStore(capacity int) *Store {
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	return &Store{
		capacity: capacity,
		records:  make([]*Record, 0, capacity),
		byID:     make(map[int64]*Record, capacity),
		subs:     make(map[chan Summary]struct{}),
	}
}

func (s *Store) Add(rec *Record) {
	id := s.nextID.Add(1)
	rec.ID = id
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now()
	}

	s.totalCount.Add(1)
	if rec.MitM {
		s.mitmCount.Add(1)
	}
	if rec.Modified {
		s.modifiedCount.Add(1)
	}

	s.mu.Lock()
	if len(s.records) >= s.capacity {
		evicted := s.records[0]
		delete(s.byID, evicted.ID)
		s.records = s.records[1:]
	}
	s.records = append(s.records, rec)
	s.byID[rec.ID] = rec
	s.mu.Unlock()

	summary := rec.ToSummary()
	s.subMu.Lock()
	for ch := range s.subs {
		select {
		case ch <- summary:
		default:
			// Drop if slow consumer
		}
	}
	s.subMu.Unlock()
}

func (s *Store) List() []Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Summary, len(s.records))
	// Return newest first
	for i := range s.records {
		out[i] = s.records[len(s.records)-1-i].ToSummary()
	}
	return out
}

func (s *Store) Get(id int64) (*Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byID[id]
	return r, ok
}

func (s *Store) Clear() {
	s.mu.Lock()
	s.records = s.records[:0]
	s.byID = make(map[int64]*Record, s.capacity)
	s.mu.Unlock()
}

func (s *Store) Stats() Stats {
	s.mu.RLock()
	stored := len(s.records)
	s.mu.RUnlock()
	return Stats{
		TotalRequests:    s.totalCount.Load(),
		MitMRequests:     s.mitmCount.Load(),
		ModifiedRequests: s.modifiedCount.Load(),
		StoredRecords:    stored,
	}
}

func (s *Store) Subscribe() (chan Summary, func()) {
	ch := make(chan Summary, 64)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch, func() {
		s.subMu.Lock()
		delete(s.subs, ch)
		close(ch)
		s.subMu.Unlock()
	}
}

// TruncateBody converts raw bytes to a safe preview string for UI inspection.
func TruncateBody(b []byte, contentType string) (text string, binary bool, truncated bool) {
	if len(b) == 0 {
		return "", false, false
	}
	if isLikelyBinary(b, contentType) {
		return "", true, false
	}
	if len(b) > maxStoredBody {
		return string(b[:maxStoredBody]), false, true
	}
	return string(b), false, false
}

func isLikelyBinary(b []byte, contentType string) bool {
	ct := contentType
	for _, prefix := range []string{"image/", "audio/", "video/", "font/", "application/octet-stream", "application/zip", "application/pdf", "application/wasm"} {
		if len(ct) >= len(prefix) && ct[:len(prefix)] == prefix {
			return true
		}
	}
	// Inspect first 512 bytes for null bytes
	n := len(b)
	if n > 512 {
		n = 512
	}
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}
