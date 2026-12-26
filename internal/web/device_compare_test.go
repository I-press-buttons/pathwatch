package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/i-press-buttons/pathwatch/internal/store"
)

func TestCompareProblem(t *testing.T) {
	tg := func(id int64, name string, measured, trouble bool) targetSeen {
		return targetSeen{ID: id, Name: name, Measured: measured, Trouble: trouble}
	}
	fine := []targetSeen{tg(1, "A", true, false), tg(2, "B", true, false), tg(3, "C", true, false)}
	one := []targetSeen{tg(1, "A", true, true), tg(2, "B", true, false), tg(3, "C", true, false)}
	two := []targetSeen{tg(1, "A", true, true), tg(2, "B", true, true), tg(3, "C", true, false)}
	none := []targetSeen{tg(1, "A", false, false)}
	cases := []struct {
		name   string
		layer  string
		in     seenInputs
		want   string
		note   string // part of the note
		target int64
	}{
		{"nobody else", "wifi", seenInputs{Targets: fine}, "device", "Only Mac saw this: probably its Wi-Fi", 0},
		{"nobody else, no cause", "", seenInputs{Targets: fine}, "device", "probably the device or its Wi-Fi", 0},
		{"local outage", "gateway", seenInputs{Targets: fine, LocalOutage: true}, "both", "router or your ISP", 0},
		{"most targets", "internet", seenInputs{Targets: two}, "both", "router or your ISP", 0},
		{"one target", "internet", seenInputs{Targets: one}, "some", "A", 1},
		{"the only target", "internet", seenInputs{Targets: one[:1]}, "some", "A", 1},
		{"nothing measured", "internet", seenInputs{Targets: none}, "unknown", "no measurements", 0},
		{"no targets", "internet", seenInputs{}, "unknown", "no measurements", 0},
		{"the Mac itself", "system", seenInputs{Targets: two, LocalOutage: true}, "device", "Mac itself", 0},
		{"dns seen by both", "dns", seenInputs{Targets: fine, DNSMeasured: true, DNSTrouble: true}, "both", "DNS", 0},
		{"dns only on the device", "dns", seenInputs{Targets: fine, DNSMeasured: true}, "device", "Only Mac", 0},
		{"dns trouble during a wifi problem", "wifi", seenInputs{Targets: fine, DNSMeasured: true, DNSTrouble: true}, "some", "DNS", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := compareProblem("Mac", c.layer, c.in)
			var id int64
			if got.TargetID != nil {
				id = *got.TargetID
			}
			if got.Seen != c.want || !strings.Contains(got.Note, c.note) || id != c.target {
				t.Fatalf("got %+v (target %d), want %s with %q, target %d", got, id, c.want, c.note, c.target)
			}
		})
	}
}

func TestTroubleInMinutes(t *testing.T) {
	m := func(n int64, loss float64) e2ePoint { return e2ePoint{n: n, loss: loss, haveLoss: n > 0} }
	quiet := m(24, 0)
	cases := []struct {
		name              string
		pts               []e2ePoint
		measured, trouble bool
	}{
		{"quiet", []e2ePoint{quiet, quiet, quiet, quiet}, true, false},
		{"one lost packet", []e2ePoint{quiet, m(10, 10), quiet, m(10, 10)}, true, false},
		{"one slightly lossy minute", []e2ePoint{quiet, m(24, 100.0/12), quiet, quiet}, true, false},
		{"two lossy minutes", []e2ePoint{quiet, m(24, 12.5), m(24, 12.5), quiet}, true, true},
		{"one dead minute", []e2ePoint{quiet, m(24, 100), quiet, quiet}, true, true},
		{"one failed slow probe", []e2ePoint{m(1, 0), m(1, 100), m(1, 0), m(1, 0)}, true, false},
		{"two failed slow probes", []e2ePoint{m(1, 0), m(1, 100), m(1, 100), m(1, 0)}, true, true},
		{"no data", []e2ePoint{{}, {}, {}, {}}, false, false},
		{"mostly no data", []e2ePoint{{}, {}, {}, quiet}, false, false},
	}
	for _, c := range cases {
		if me, tr := troubleIn(c.pts, 5); me != c.measured || tr != c.trouble {
			t.Errorf("%s: measured %v trouble %v, want %v %v", c.name, me, tr, c.measured, c.trouble)
		}
	}
	// two bad minutes in a three-hour problem say nothing about it
	long := make([]e2ePoint, 180)
	for i := range long {
		long[i] = quiet
	}
	long[3], long[90] = m(24, 100), m(24, 100)
	if _, tr := troubleIn(long, 5); tr {
		t.Error("two bad minutes of 180 count as trouble")
	}
}

// Through the store: recorded rounds decide what pathwatch saw.
func TestCompareFromRecordedRounds(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	start := time.Now().Add(-30 * time.Minute).Truncate(time.Minute)
	end := start.Add(5 * time.Minute)
	var paths []int64
	var ids []int64
	for _, name := range []string{"one", "two"} {
		row, err := f.st.CreateUITarget(name, "192.0.2.1", "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, row.ID)
		pid, err := f.st.NewPath(row.ID, "192.0.2.1", 1, start.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, pid)
	}
	record := func(i int, from, to time.Time, ok bool) {
		for ts := from; ts.Before(to); ts = ts.Add(5 * time.Second) {
			h := store.Hop{TTL: 1}
			if ok {
				h = store.Hop{TTL: 1, Status: 1, RTT: 5 * time.Millisecond, Resp: 1}
			}
			f.st.RecordRound(store.Round{TargetID: ids[i], TS: ts, PathID: paths[i], Hops: []store.Hop{h}})
		}
	}
	for i := range ids {
		record(i, start.Add(-10*time.Minute), start, true)
		record(i, start, end, false)
		record(i, end, end.Add(10*time.Minute), true)
	}
	d := store.Device{ID: 1, Name: "Mac"}
	look := func(s, e time.Time) string {
		got, err := f.srv.seenOf(context.Background(), d, store.DeviceProblem{Start: s, End: &e, Layer: "internet"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return got.Seen
	}
	f.waitFor("the rounds", func() bool {
		for _, id := range ids {
			if last, ok := f.st.LastRoundTime(id); !ok || last.Before(end.Add(10*time.Minute-5*time.Second)) {
				return false
			}
		}
		return true
	})
	if got := look(start, end); got != "both" {
		t.Errorf("during the outage: %s, want both", got)
	}
	if got := look(end.Add(6*time.Minute), end.Add(8*time.Minute)); got != "device" {
		t.Errorf("after recovery: %s, want device", got)
	}
	if got := look(start.Add(-5*time.Hour), start.Add(-4*time.Hour)); got != "unknown" {
		t.Errorf("before any measurement: %s, want unknown", got)
	}
}
