package web

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/i-press-buttons/pathwatch/internal/config"
	"github.com/i-press-buttons/pathwatch/internal/store"
)

// Comparing a device's problem with what pathwatch measured at the time answers "is it that
// computer or the network?". It is worked out when asked for, from the measurements.

const (
	// A device needs a second failed check, two minutes later, to call something an outage, so
	// the trouble began a little before the time it reports.
	compareLead = 4 * time.Minute
	// The start of a long problem says what it was; the rest is only more of it.
	compareMax = 6 * time.Hour
	// A minute's data is complete by then (samples are written with a delay).
	compareSettled = 3 * time.Minute
	compareRecheck = 30 * time.Second
	compareCache   = 2000
)

// What pathwatch saw during a device's problem.
const (
	seenBoth    = "both"    // the network had trouble: probably the router or the ISP
	seenSome    = "some"    // part of what pathwatch watches had trouble
	seenDevice  = "device"  // only the device had trouble
	seenUnknown = "unknown" // pathwatch was not measuring
)

type seenResult struct {
	Seen     string
	Note     string
	TargetID *int64 // the target that had trouble, when it was a single one
}

type targetSeen struct {
	ID                int64
	Name              string
	Measured, Trouble bool
}

type seenInputs struct {
	Targets     []targetSeen
	LocalOutage bool
	DNSMeasured bool
	DNSTrouble  bool
}

func compareProblem(device, layer string, in seenInputs) seenResult {
	if layer == "system" {
		return seenResult{Seen: seenDevice, Note: "This is about " + device + " itself, not the network."}
	}
	var bad []targetSeen
	measured := 0
	for _, t := range in.Targets {
		if t.Measured || t.Trouble {
			measured++
		}
		if t.Trouble {
			bad = append(bad, t)
		}
	}
	switch {
	case in.LocalOutage, len(bad) >= 2 && len(bad)*2 >= measured:
		return seenResult{Seen: seenBoth, Note: "pathwatch saw trouble too: probably the router or your ISP."}
	case layer == "dns" && in.DNSTrouble:
		return seenResult{Seen: seenBoth, Note: "pathwatch's DNS checks failed too: probably the DNS server, not " + device + "."}
	case len(bad) == 1:
		id := bad[0].ID
		return seenResult{Seen: seenSome, Note: "pathwatch had trouble reaching " + bad[0].Name + " at the time too.", TargetID: &id}
	case len(bad) > 1:
		names := make([]string, 0, 3)
		for _, t := range bad[:min(3, len(bad))] {
			names = append(names, t.Name)
		}
		if len(bad) > 3 {
			names = append(names, "others")
		}
		return seenResult{Seen: seenSome, Note: "pathwatch had trouble reaching " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " at the time too."}
	case in.DNSTrouble:
		return seenResult{Seen: seenSome, Note: "pathwatch's DNS checks failed at the time too."}
	case measured == 0 && (layer != "dns" || !in.DNSMeasured):
		return seenResult{Seen: seenUnknown, Note: "pathwatch has no measurements from that time to compare with."}
	case layer == "wifi":
		return seenResult{Seen: seenDevice, Note: "Only " + device + " saw this: probably its Wi-Fi."}
	}
	return seenResult{Seen: seenDevice, Note: "Only " + device + " saw this: probably the device or its Wi-Fi."}
}

// troubleIn judges one-minute points: measured when at least half the minutes have data, trouble
// when enough of them were bad. A minute is bad when its loss is over the limit and more than a
// single packet, or at least half of what was sent; the latter counts double. One lost sample is
// never trouble, however slow the probe.
func troubleIn(pts []e2ePoint, limitPct float64) (measured, trouble bool) {
	withData, score := 0, 0
	var lost int64
	for _, p := range pts {
		if p.n == 0 || !p.haveLoss {
			continue
		}
		withData++
		n := int64(math.Round(float64(p.n) * p.loss / 100))
		switch {
		case p.loss >= 50:
			score += 2
		case p.loss > limitPct && n >= 2:
			score++
		default:
			continue
		}
		lost += n
	}
	measured = withData > 0 && withData*2 >= len(pts)
	return measured, measured && lost >= 2 && score >= 2 && score*10 >= len(pts)
}

// alertsThatMeanTrouble are the rules about reaching a target (not, say, an expiring certificate).
var alertsThatMeanTrouble = map[string]bool{"http_failure": true, "tcp_failure": true, "final_hop_loss": true, "path_degradation": true}

type compareKey struct {
	device, start, end int64 // end 0: still going on
	layer              string
}

type compareEntry struct {
	res     seenResult
	expires time.Time // zero: never
}

type compareStore struct {
	mu sync.Mutex
	m  map[compareKey]compareEntry
}

// seenOf says what pathwatch saw during a device's problem.
func (s *Server) seenOf(ctx context.Context, d store.Device, p store.DeviceProblem, now time.Time) (seenResult, error) {
	key := compareKey{device: d.ID, start: p.Start.UnixMilli(), layer: p.Layer}
	end := now
	if p.End != nil {
		end = *p.End
		key.end = end.UnixMilli()
	} else if !d.LastReport.IsZero() && now.Sub(d.LastReport) > deviceHeardFor {
		end = d.LastReport // nothing is known about the device after that
	}
	s.compared.mu.Lock()
	e, ok := s.compared.m[key]
	s.compared.mu.Unlock()
	if ok && (e.expires.IsZero() || now.Before(e.expires)) {
		return e.res, nil
	}
	in, err := s.seenInputs(ctx, p.Start.Add(-compareLead), end.Add(time.Minute), now)
	if err != nil {
		return seenResult{}, err
	}
	e = compareEntry{res: compareProblem(d.Name, p.Layer, in)}
	if p.End == nil || now.Sub(end) < compareSettled {
		e.expires = now.Add(compareRecheck)
	}
	s.compared.mu.Lock()
	if s.compared.m == nil || len(s.compared.m) >= compareCache {
		s.compared.m = map[compareKey]compareEntry{}
	}
	s.compared.m[key] = e
	s.compared.mu.Unlock()
	return e.res, nil
}

func (s *Server) seenInputs(ctx context.Context, from, to, now time.Time) (seenInputs, error) {
	var in seenInputs
	from = from.Truncate(time.Minute)
	if to.Sub(from) > compareMax {
		to = from.Add(compareMax)
	}
	if to.After(now) {
		to = now
	}
	if !to.After(from) {
		return in, nil
	}
	// Raw samples are the freshest; the 1-minute rollups are kept longer and are quicker to read.
	tier := store.Tier1m
	if to.Sub(from) <= time.Hour && now.Sub(to) < time.Hour {
		tier = store.TierRaw
	}
	plan := store.Plan{Tier: tier, From: from, To: to, Step: time.Minute, N: int((to.Sub(from) + time.Minute - 1) / time.Minute)}
	limit := s.cfg().Status.DegradedLossPct

	evs, err := s.d.Store.Events(store.EventQuery{From: from, To: to, Kinds: []string{store.EventLocalOutage}})
	if err != nil {
		return in, err
	}
	in.LocalOutage = len(evs) > 0

	rows, err := s.d.Store.Targets(false)
	if err != nil {
		return in, err
	}
	for _, row := range rows {
		v := s.viewOf(row)
		t := targetSeen{ID: row.ID, Name: v.row.Name}
		pts, err := s.reachability(ctx, v, plan)
		if err != nil {
			return in, err
		}
		t.Measured, t.Trouble = troubleIn(pts, limit)
		if !t.Trouble {
			alerts, err := s.d.Store.AlertsOverlapping(row.ID, from, to)
			if err != nil {
				return in, err
			}
			for _, a := range alerts {
				t.Trouble = t.Trouble || alertsThatMeanTrouble[a.RuleType]
			}
		}
		in.Targets = append(in.Targets, t)
	}
	if s.d.Sched != nil {
		for _, d := range s.d.Sched.DNSStates() {
			pc, err := s.d.Store.ProbeCells(ctx, d.ProbeID, config.ProbeDNS, plan, store.CellOpts{NoHist: true})
			if err != nil {
				return in, err
			}
			total := pc.Total()
			in.DNSMeasured = in.DNSMeasured || total.N > 0
			in.DNSTrouble = in.DNSTrouble || total.Errors >= 2 && total.Errors*2 >= total.N
		}
	}
	return in, nil
}

// reachability is the end-to-end series of a target, except that the last router answering on the
// way to a silent destination does not count: it often limits its replies, which looks like loss.
func (s *Server) reachability(ctx context.Context, v targetView, plan store.Plan) ([]e2ePoint, error) {
	res, err := s.e2e(ctx, v, plan, false)
	if err != nil || res.source != "last_hop" {
		return res.points, err
	}
	ps := v.probesOfType(config.ProbeHTTP)
	if len(ps) == 0 {
		return nil, nil
	}
	pc, err := s.d.Store.ProbeCells(ctx, ps[0].ID, config.ProbeHTTP, plan, store.CellOpts{NoHist: true})
	if err != nil {
		return nil, err
	}
	pts := make([]e2ePoint, 0, len(pc.Rolls))
	for _, r := range pc.Rolls {
		pts = append(pts, pointFromProbe(r))
	}
	return pts, nil
}

func (c *compareStore) forget(device int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.m {
		if k.device == device {
			delete(c.m, k)
		}
	}
}
