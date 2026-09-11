package behavior

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func testIP(value string) net.IP { return net.ParseIP(value) }

func TestEngineDefaultsAndCounts(t *testing.T) {
	engine := New(Config{})
	defer engine.Close()

	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 3; i++ {
		engine.Observe(ctx, Event{IP: testIP("198.51.100.7"), Type: EventRequest, CreatedAt: now})
	}
	engine.Observe(ctx, Event{IP: testIP("198.51.100.7"), Type: EventAttack, CreatedAt: now})

	snapshot := engine.Snapshot(ctx, testIP("198.51.100.7"))
	if len(snapshot.Windows) != 4 {
		t.Fatalf("expected the 4 default windows, got %d", len(snapshot.Windows))
	}
	oneMinute := snapshot.Windows[time.Minute.String()]
	if oneMinute[EventRequest] != 3 || oneMinute[EventAttack] != 1 {
		t.Fatalf("unexpected counts: %+v", oneMinute)
	}
}

func TestEngineObserveIgnoresInvalidEvents(t *testing.T) {
	engine := New(Config{CleanupEvery: time.Hour})
	defer engine.Close()

	ctx := context.Background()
	engine.Observe(ctx, Event{IP: nil, Type: EventRequest})
	engine.Observe(ctx, Event{IP: net.IP{1, 2, 3}, Type: EventRequest})

	if snapshot := engine.Snapshot(ctx, net.IP{1, 2, 3}); len(snapshot.Windows) != 0 {
		t.Fatalf("invalid events must not be recorded: %+v", snapshot.Windows)
	}
}

func TestEngineWindowExcludesOldEvents(t *testing.T) {
	engine := New(Config{
		Retention:    time.Hour,
		Windows:      []time.Duration{time.Minute},
		CleanupEvery: time.Hour,
	})
	defer engine.Close()

	ctx := context.Background()
	engine.Observe(ctx, Event{IP: testIP("198.51.100.8"), Type: EventRequest, CreatedAt: time.Now().Add(-2 * time.Minute)})

	snapshot := engine.Snapshot(ctx, testIP("198.51.100.8"))
	if got := snapshot.Windows[time.Minute.String()][EventRequest]; got != 0 {
		t.Fatalf("event outside the 1m window counted: %d", got)
	}
}

func TestEngineEvictsOldestIPAtCapacity(t *testing.T) {
	engine := New(Config{MaxIPs: 2, Retention: time.Hour, CleanupEvery: time.Hour})
	defer engine.Close()

	ctx := context.Background()
	base := time.Now()
	engine.Observe(ctx, Event{IP: testIP("10.0.0.1"), Type: EventRequest, CreatedAt: base})
	engine.Observe(ctx, Event{IP: testIP("10.0.0.2"), Type: EventRequest, CreatedAt: base.Add(time.Millisecond)})
	engine.Observe(ctx, Event{IP: testIP("10.0.0.3"), Type: EventRequest, CreatedAt: base.Add(2 * time.Millisecond)})

	if got := engine.Snapshot(ctx, testIP("10.0.0.1")).Windows[time.Minute.String()][EventRequest]; got != 0 {
		t.Fatalf("the oldest IP should have been evicted, got %d", got)
	}
	if got := engine.Snapshot(ctx, testIP("10.0.0.3")).Windows[time.Minute.String()][EventRequest]; got != 1 {
		t.Fatalf("the newest IP should be retained, got %d", got)
	}
}

func TestEngineCleanupDropsExpiredIPs(t *testing.T) {
	engine := New(Config{
		Retention:    time.Millisecond,
		Windows:      []time.Duration{time.Minute},
		CleanupEvery: time.Hour,
	})
	defer engine.Close()

	engine.Observe(context.Background(), Event{
		IP:        testIP("198.51.100.20"),
		Type:      EventRequest,
		CreatedAt: time.Now().Add(-time.Hour),
	})
	engine.cleanup(time.Now())

	if _, ok := engine.ips["198.51.100.20"]; ok {
		t.Fatal("expired IP entry should have been removed")
	}
}

func TestEngineCanonicalizesIPv4MappedAddresses(t *testing.T) {
	engine := New(Config{CleanupEvery: time.Hour})
	defer engine.Close()

	ctx := context.Background()
	engine.Observe(ctx, Event{IP: net.ParseIP("::ffff:203.0.113.9"), Type: EventRequest, CreatedAt: time.Now()})

	snapshot := engine.Snapshot(ctx, net.ParseIP("203.0.113.9"))
	if got := snapshot.Windows[time.Minute.String()][EventRequest]; got != 1 {
		t.Fatalf("IPv4-mapped address not canonicalized, got %d", got)
	}
}

func TestEngineNilReceiverIsSafe(t *testing.T) {
	var engine *Engine
	engine.Close()
	engine.Observe(context.Background(), Event{IP: testIP("10.0.0.1"), Type: EventRequest})

	if snapshot := engine.Snapshot(context.Background(), testIP("10.0.0.1")); len(snapshot.Windows) != 0 {
		t.Fatalf("nil engine snapshot should be empty: %+v", snapshot.Windows)
	}
}

func TestEngineCloseIsIdempotent(t *testing.T) {
	engine := New(Config{CleanupEvery: time.Hour})
	engine.Close()
	engine.Close()
}

func TestEngineConcurrentAccess(t *testing.T) {
	engine := New(Config{MaxIPs: 16, CleanupEvery: time.Hour})
	defer engine.Close()

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			target := net.ParseIP(fmt.Sprintf("10.0.0.%d", n+1))
			for j := 0; j < 100; j++ {
				engine.Observe(ctx, Event{IP: target, Type: EventRequest, CreatedAt: time.Now()})
				engine.Snapshot(ctx, target)
			}
		}(i)
	}
	wg.Wait()
}
