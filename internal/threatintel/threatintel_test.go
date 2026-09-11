package threatintel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zhiyuwaf/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func stubResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newStubAbuseIPDB(rt roundTripFunc) *AbuseIPDB {
	client := NewAbuseIPDB("test-key")
	client.client = &http.Client{Transport: rt}
	return client
}

func TestAbuseIPDBName(t *testing.T) {
	if got := NewAbuseIPDB("k").Name(); got != "abuseipdb" {
		t.Fatalf("Name = %q", got)
	}
}

func TestAbuseIPDBRequiresAPIKey(t *testing.T) {
	if _, err := NewAbuseIPDB("").Fetch(context.Background()); err == nil {
		t.Fatal("an empty API key must be rejected")
	}
}

func TestAbuseIPDBParsesAndTrimsIPs(t *testing.T) {
	client := newStubAbuseIPDB(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", req.Method)
		}
		if got := req.Header.Get("Key"); got != "test-key" {
			t.Errorf("Key header = %q", got)
		}
		if got := req.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept header = %q", got)
		}
		if req.URL.Host != "api.abuseipdb.com" {
			t.Errorf("host = %q", req.URL.Host)
		}
		return stubResponse(http.StatusOK, `{"data":[{"ipAddress":"1.2.3.4"},{"ipAddress":"  "},{"ipAddress":" 5.6.7.8 "}]}`), nil
	})

	ips, err := client.Fetch(context.Background())
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(ips) != 2 || ips[0] != "1.2.3.4" || ips[1] != "5.6.7.8" {
		t.Fatalf("unexpected IPs: %#v", ips)
	}
}

func TestAbuseIPDBReportsHTTPStatus(t *testing.T) {
	client := newStubAbuseIPDB(func(*http.Request) (*http.Response, error) {
		return stubResponse(http.StatusTooManyRequests, "rate limited"), nil
	})
	_, err := client.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected a 429 error, got %v", err)
	}
}

func TestAbuseIPDBReportsDecodeError(t *testing.T) {
	client := newStubAbuseIPDB(func(*http.Request) (*http.Response, error) {
		return stubResponse(http.StatusOK, "not json"), nil
	})
	if _, err := client.Fetch(context.Background()); err == nil {
		t.Fatal("expected a decode error")
	}
}

func TestAbuseIPDBReportsNetworkError(t *testing.T) {
	client := newStubAbuseIPDB(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("boom")
	})
	if _, err := client.Fetch(context.Background()); err == nil {
		t.Fatal("expected a network error")
	}
}

type fakeFeed struct {
	name  string
	ips   []string
	err   error
	calls atomic.Int32
}

func (f *fakeFeed) Name() string { return f.name }

func (f *fakeFeed) Fetch(context.Context) ([]string, error) {
	f.calls.Add(1)
	return f.ips, f.err
}

type fakeStore struct {
	mu      sync.Mutex
	entries []model.IPEntry
	err     error
}

func (s *fakeStore) AddIPEntry(entry model.IPEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.entries = append(s.entries, entry)
	return nil
}

func (s *fakeStore) ListIPEntries(string) ([]model.IPEntry, error) { return nil, nil }

func (s *fakeStore) snapshot() []model.IPEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.IPEntry(nil), s.entries...)
}

func TestSyncerStoresFetchedIPsAndNotifies(t *testing.T) {
	feed := &fakeFeed{name: "fake", ips: []string{"1.2.3.4", "5.6.7.8"}}
	store := &fakeStore{}
	var notified atomic.Int32
	syncer := NewSyncer(feed, store, func() { notified.Add(1) })

	syncer.Sync()

	entries := store.snapshot()
	if len(entries) != 2 {
		t.Fatalf("stored %d entries, want 2", len(entries))
	}
	for _, entry := range entries {
		if entry.ListType != "blacklist" {
			t.Errorf("ListType = %q, want blacklist", entry.ListType)
		}
		if entry.ID == "" {
			t.Error("entry is missing an ID")
		}
		if !strings.Contains(entry.Note, "fake") {
			t.Errorf("Note = %q, want the feed name", entry.Note)
		}
	}
	if notified.Load() != 1 {
		t.Fatalf("onChanged called %d times, want 1", notified.Load())
	}
	lastSync, count := syncer.Status()
	if count != 2 || lastSync.IsZero() {
		t.Fatalf("status = (%v, %d), want a non-zero time and count 2", lastSync, count)
	}
}

func TestSyncerFeedErrorLeavesStateUnchanged(t *testing.T) {
	feed := &fakeFeed{name: "fake", err: errors.New("upstream down")}
	store := &fakeStore{}
	var notified atomic.Int32
	syncer := NewSyncer(feed, store, func() { notified.Add(1) })

	syncer.Sync()

	if entries := store.snapshot(); len(entries) != 0 {
		t.Fatalf("no entries should be stored on a feed error, got %d", len(entries))
	}
	if notified.Load() != 0 {
		t.Fatal("onChanged must not fire when the fetch fails")
	}
	if lastSync, count := syncer.Status(); !lastSync.IsZero() || count != 0 {
		t.Fatalf("status = (%v, %d), want zero values", lastSync, count)
	}
}

func TestSyncerStoreErrorStillUpdatesStatus(t *testing.T) {
	feed := &fakeFeed{name: "fake", ips: []string{"1.2.3.4"}}
	store := &fakeStore{err: errors.New("write failed")}
	var notified atomic.Int32
	syncer := NewSyncer(feed, store, func() { notified.Add(1) })

	syncer.Sync()

	if lastSync, count := syncer.Status(); lastSync.IsZero() || count != 1 {
		t.Fatalf("status = (%v, %d), want a time and count 1", lastSync, count)
	}
	if notified.Load() != 1 {
		t.Fatalf("onChanged called %d times, want 1", notified.Load())
	}
}

func TestSyncerStopWithoutStartIsSafe(t *testing.T) {
	syncer := NewSyncer(&fakeFeed{name: "fake"}, &fakeStore{}, nil)
	syncer.Stop()
	syncer.Stop()
}

func TestSyncerCanRestartAfterStop(t *testing.T) {
	feed := &fakeFeed{name: "fake", ips: []string{"1.2.3.4"}}
	store := &fakeStore{}
	syncer := NewSyncer(feed, store, nil)

	syncer.Start(5 * time.Millisecond)
	waitFor(t, time.Second, func() bool { return len(store.snapshot()) > 0 })
	syncer.Stop()

	syncer.Start(5 * time.Millisecond)
	waitFor(t, time.Second, func() bool {
		syncer.mu.Lock()
		defer syncer.mu.Unlock()
		return syncer.running
	})
	syncer.Stop()
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not satisfied before the timeout")
}
