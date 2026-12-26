package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/i-press-buttons/pathwatch/internal/store"
)

// Devices are other computers that report their own problems (EndPlot on a laptop). Each has a
// key that lets it do exactly that and nothing else; everything else here needs the login.

const (
	deviceReportPath   = "/api/devices/report"
	deviceKeyPrefix    = "pwd_"
	maxDevices         = 20
	maxDeviceName      = 60
	maxDeviceReport    = 1 << 20
	maxDeviceEntries   = 2000 // of each kind in a report
	maxDeviceHeadline  = 500
	maxDeviceClockSkew = 5 * time.Minute
	deviceHeardFor     = 10 * time.Minute // devices report every 2 minutes
	deviceDays         = 7
	deviceProblemsMax  = 20
)

func hashDeviceKey(key string) []byte {
	h := sha256.Sum256([]byte(key))
	return h[:]
}

// oneLine drops control characters and extra space, and cuts at max characters.
func oneLine(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError }), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

func oneOf(v *string, allowed ...string) string {
	if v != nil {
		for _, a := range allowed {
			if *v == a {
				return a
			}
		}
	}
	return ""
}

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	if !requireJSON(w, r) {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if n := utf8.RuneCountInString(name); n == 0 || n > maxDeviceName || strings.ContainsFunc(name, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, "name must be 1 to 60 characters")
		return
	}
	list, err := s.d.Store.Devices()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if len(list) >= maxDevices {
		writeError(w, http.StatusBadRequest, "at most 20 devices; remove one first")
		return
	}
	raw := make([]byte, 32)
	rand.Read(raw) // never fails (crypto/rand)
	key := deviceKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	d, err := s.d.Store.CreateDevice(name, hashDeviceKey(key), s.now())
	if errors.Is(err, store.ErrDuplicate) {
		writeError(w, http.StatusConflict, "a device named "+strconv.Quote(name)+" already exists")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": d.ID, "name": d.Name, "key": key})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	switch err := s.d.Store.DeleteDevice(id); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "device not found")
	case err != nil:
		s.internal(w, r, err)
	default:
		s.compared.forget(id) // ids can be reused
		w.WriteHeader(http.StatusNoContent)
	}
}

type deviceJSON struct {
	ID         int64               `json:"id"`
	Name       string              `json:"name"`
	App        string              `json:"app"`
	CreatedAt  int64               `json:"created_at"`
	LastReport *int64              `json:"last_report"`
	Heard      bool                `json:"heard"`
	Problems   []deviceProblemJSON `json:"problems"`
	Gaps       []deviceGapJSON     `json:"gaps"`
}

type deviceProblemJSON struct {
	StartedAt int64   `json:"started_at"`
	EndedAt   *int64  `json:"ended_at"`
	Kind      string  `json:"kind"`
	Status    *string `json:"status"`
	Layer     *string `json:"layer"`
	Headline  string  `json:"headline"`
	Seen      string  `json:"seen"`
	Note      string  `json:"note"`
	TargetID  *int64  `json:"target_id"`
}

type deviceGapJSON struct {
	StartedAt int64  `json:"started_at"`
	EndedAt   *int64 `json:"ended_at"`
	Reason    string `json:"reason"`
}

func strOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func msOrNil(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	return msPtr(*t)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	list, err := s.d.Store.Devices()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	now := s.now()
	since := now.Add(-deviceDays * 24 * time.Hour)
	out := make([]deviceJSON, 0, len(list))
	for _, d := range list {
		dj := deviceJSON{ID: d.ID, Name: d.Name, App: d.App, CreatedAt: d.CreatedAt.UnixMilli(), LastReport: msPtr(d.LastReport),
			Heard: !d.LastReport.IsZero() && now.Sub(d.LastReport) <= deviceHeardFor, Problems: []deviceProblemJSON{}, Gaps: []deviceGapJSON{}}
		problems, err := s.d.Store.DeviceProblems(d.ID, since, deviceProblemsMax)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, p := range problems {
			seen, err := s.seenOf(r.Context(), d, p, now)
			if err != nil {
				s.queryFailed(w, r, err)
				return
			}
			dj.Problems = append(dj.Problems, deviceProblemJSON{StartedAt: p.Start.UnixMilli(), EndedAt: msOrNil(p.End), Kind: p.Kind,
				Status: strOrNil(p.Status), Layer: strOrNil(p.Layer), Headline: p.Headline, Seen: seen.Seen, Note: seen.Note, TargetID: seen.TargetID})
		}
		gaps, err := s.d.Store.DeviceGaps(d.ID, since)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, g := range gaps {
			dj.Gaps = append(dj.Gaps, deviceGapJSON{StartedAt: g.Start.UnixMilli(), EndedAt: msOrNil(g.End), Reason: g.Reason})
		}
		out = append(out, dj)
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// deviceOf returns the device whose key the request carries, or answers it. Wrong keys are
// limited apart from wrong logins: a laptop with an old key must not lock its user out.
func (s *Server) deviceOf(w http.ResponseWriter, r *http.Request) (store.Device, bool) {
	refuse := func() {
		w.Header().Set("WWW-Authenticate", `Bearer realm="pathwatch"`)
		writeError(w, http.StatusUnauthorized, "a valid device key is required")
	}
	scheme, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || key == "" {
		refuse()
		return store.Device{}, false
	}
	var d store.Device
	var failed error
	ok, retry := s.keyLimiter.attempt(s.now(), r.RemoteAddr, "(device key)", s.log, func() bool {
		var err error
		d, err = s.d.Store.DeviceByKey(hashDeviceKey(strings.TrimSpace(key)))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			failed = err
			return true // not the device's fault
		}
		return err == nil
	})
	switch {
	case failed != nil:
		s.internal(w, r, failed)
		return d, false
	case ok:
		return d, true
	case retry > 0:
		w.Header().Set("Retry-After", retryAfterSeconds(retry))
		writeError(w, http.StatusTooManyRequests, "too many wrong device keys")
	default:
		refuse()
	}
	return d, false
}

type reportEntry struct {
	StartedAt int64   `json:"started_at"`
	EndedAt   *int64  `json:"ended_at"`
	Kind      *string `json:"kind"`
	Status    *string `json:"status"`
	Layer     *string `json:"layer"`
	Headline  string  `json:"headline"`
	Reason    string  `json:"reason"`
}

// times checks an entry's times against the clock: they are in the past and in order.
func (e reportEntry) times(now time.Time) (time.Time, *time.Time, bool) {
	latest := now.Add(maxDeviceClockSkew).UnixMilli()
	if e.StartedAt <= 0 || e.StartedAt > latest {
		return time.Time{}, nil, false
	}
	start := time.UnixMilli(e.StartedAt)
	if e.EndedAt == nil {
		return start, nil, true
	}
	if *e.EndedAt < e.StartedAt || *e.EndedAt > latest {
		return time.Time{}, nil, false
	}
	end := time.UnixMilli(*e.EndedAt)
	return start, &end, true
}

// entries decodes a list one by one, so an entry that makes no sense costs only itself. The list
// is oldest first; of too many, the newest are kept. add returns false for an unusable entry.
func entries(list []json.RawMessage, add func(reportEntry) bool) (skipped int) {
	if n := len(list) - maxDeviceEntries; n > 0 {
		skipped, list = n, list[n:]
	}
	for _, raw := range list {
		var e reportEntry
		if json.Unmarshal(raw, &e) != nil || !add(e) {
			skipped++
		}
	}
	return skipped
}

func (s *Server) handleDeviceReport(w http.ResponseWriter, r *http.Request) {
	d, ok := s.deviceOf(w, r)
	if !ok || !requireJSON(w, r) {
		return
	}
	var req struct {
		V        int               `json:"v"`
		App      string            `json:"app"`
		Problems []json.RawMessage `json:"problems"`
		Gaps     []json.RawMessage `json:"gaps"`
	}
	if !decodeUpTo(w, r, &req, false, maxDeviceReport) {
		return
	}
	if req.V != 1 {
		writeError(w, http.StatusBadRequest, "unsupported report version; update pathwatch or the device's app")
		return
	}
	now := s.now()
	var problems []store.DeviceProblem
	skipped := entries(req.Problems, func(e reportEntry) bool {
		start, end, ok := e.times(now)
		kind := oneOf(e.Kind, "outage", "brief")
		if !ok || kind == "" {
			return false
		}
		problems = append(problems, store.DeviceProblem{Start: start, End: end, Kind: kind,
			Status:   oneOf(e.Status, "fault", "suspect"),
			Layer:    oneOf(e.Layer, "system", "wifi", "gateway", "internet", "dns", "http"),
			Headline: oneLine(e.Headline, maxDeviceHeadline)})
		return true
	})
	var gaps []store.DeviceGap
	skipped += entries(req.Gaps, func(e reportEntry) bool {
		start, end, ok := e.times(now)
		reason := oneLine(e.Reason, 40)
		if !ok || reason == "" {
			return false
		}
		gaps = append(gaps, store.DeviceGap{Start: start, End: end, Reason: reason})
		return true
	})
	switch err := s.d.Store.SaveDeviceReport(d.ID, oneLine(req.App, 60), problems, gaps, now); {
	case errors.Is(err, store.ErrNotFound): // removed just now
		writeError(w, http.StatusUnauthorized, "a valid device key is required")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	if skipped > 0 {
		s.log.Warn("skipped unusable entries in a device report", "device", d.Name, "skipped", skipped)
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d.Name, "skipped": skipped})
}
