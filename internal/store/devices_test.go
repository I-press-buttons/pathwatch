package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func deviceFixture(t *testing.T) (*Store, time.Time, Device) {
	t.Helper()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	s := openTest(t, func() time.Time { return now })
	d, err := s.CreateDevice("MacBook", []byte("hash-1"), now)
	if err != nil {
		t.Fatal(err)
	}
	return s, now, d
}

func TestDeviceLifecycle(t *testing.T) {
	s, now, d := deviceFixture(t)
	if _, err := s.CreateDevice("macbook", []byte("hash-2"), now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same name in another case: %v, want ErrDuplicate", err)
	}
	got, err := s.DeviceByKey([]byte("hash-1"))
	if err != nil || got.ID != d.ID || got.Name != "MacBook" || !got.LastReport.IsZero() {
		t.Fatalf("DeviceByKey = %+v, %v", got, err)
	}
	if _, err := s.DeviceByKey([]byte("nope")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key: %v, want ErrNotFound", err)
	}
	if err := s.SaveDeviceReport(d.ID, "EndPlot 1.0", []DeviceProblem{{Start: now, Kind: "outage", Headline: "x"}},
		[]DeviceGap{{Start: now, Reason: "asleep"}}, now); err != nil {
		t.Fatal(err)
	}
	list, err := s.Devices()
	if err != nil || len(list) != 1 || list[0].App != "EndPlot 1.0" || !list[0].LastReport.Equal(now) {
		t.Fatalf("Devices = %+v, %v", list, err)
	}
	if err := s.DeleteDevice(d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDevice(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	ps, _ := s.DeviceProblems(d.ID, time.Time{}, 10)
	gs, _ := s.DeviceGaps(d.ID, time.Time{})
	if len(ps) != 0 || len(gs) != 0 {
		t.Fatalf("rows left after delete: %v %v", ps, gs)
	}
	if err := s.SaveDeviceReport(d.ID, "", nil, nil, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("report for a deleted device: %v, want ErrNotFound", err)
	}
}

func TestDeviceReportIsIdempotentAndCloses(t *testing.T) {
	s, now, d := deviceFixture(t)
	t0 := now
	open := DeviceProblem{Start: t0, Kind: "outage", Status: "fault", Layer: "wifi", Headline: "weak"}
	for range 2 {
		if err := s.SaveDeviceReport(d.ID, "", []DeviceProblem{open}, nil, t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := s.DeviceProblems(d.ID, t0.Add(-time.Hour), 10)
	if err != nil || len(ps) != 1 || ps[0].End != nil || ps[0].Layer != "wifi" || ps[0].Status != "fault" || ps[0].Headline != "weak" {
		t.Fatalf("after two reports: %+v, %v", ps, err)
	}
	ended := open
	ended.End = ptrTime(t0.Add(5 * time.Minute))
	next := DeviceProblem{Start: t0.Add(5 * time.Minute), Kind: "outage", Headline: "dns"}
	if err := s.SaveDeviceReport(d.ID, "", []DeviceProblem{ended, next}, nil, t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ps, _ = s.DeviceProblems(d.ID, t0.Add(-time.Hour), 10)
	if len(ps) != 2 || ps[0].Headline != "dns" || ps[1].End == nil || !ps[1].End.Equal(*ended.End) {
		t.Fatalf("closed problem, newest first: %+v", ps)
	}
	// The device no longer lists its open problem: it ended when last heard of.
	if err := s.SaveDeviceReport(d.ID, "", nil, nil, t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ps, _ = s.DeviceProblems(d.ID, t0.Add(-time.Hour), 10)
	if ps[0].End == nil || !ps[0].End.Equal(t0.Add(6*time.Minute)) {
		t.Fatalf("unlisted open problem: %+v", ps[0])
	}
	if ps, _ = s.DeviceProblems(d.ID, t0.Add(-time.Hour), 1); len(ps) != 1 {
		t.Fatalf("limit ignored: %d", len(ps))
	}
}

func TestDeviceRetention(t *testing.T) {
	s, now, d := deviceFixture(t)
	s.SetRetention(Retention{Rollup1m: 30 * 24 * time.Hour})
	old := now.Add(-40 * 24 * time.Hour)
	if err := s.SaveDeviceReport(d.ID, "", []DeviceProblem{
		{Start: old, End: ptrTime(old.Add(time.Hour)), Kind: "outage"},
		{Start: old.Add(2 * time.Hour), Kind: "outage"},
		{Start: now.Add(-time.Hour), End: ptrTime(now), Kind: "brief"},
	}, []DeviceGap{{Start: old, End: ptrTime(old.Add(time.Hour)), Reason: "asleep"}, {Start: now, Reason: "paused"}}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(context.Background()); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.DeviceProblems(d.ID, time.Time{}, 10)
	gs, _ := s.DeviceGaps(d.ID, time.Time{})
	if len(ps) != 2 || len(gs) != 1 || gs[0].Reason != "paused" {
		t.Fatalf("after retention: %+v %+v", ps, gs)
	}
}
