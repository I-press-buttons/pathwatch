package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (f *fixture) addDevice(name string) (int64, string) {
	f.t.Helper()
	resp, b := f.postJSON("/api/devices", map[string]string{"name": name})
	var out struct {
		ID        int64
		Name, Key string
	}
	if err := json.Unmarshal(b, &out); err != nil || resp.StatusCode != 201 || !strings.HasPrefix(out.Key, "pwd_") || len(out.Key) != 47 {
		f.t.Fatalf("create device: %d %s", resp.StatusCode, b)
	}
	return out.ID, out.Key
}

// report posts as a device would: a key, no login.
func (f *fixture) report(key string, body any) (int, string, http.Header) {
	f.t.Helper()
	raw, ok := body.(string)
	if !ok {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/devices/report", strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, out.String(), resp.Header
}

type devicesReply struct {
	Devices []struct {
		ID         int64
		Name, App  string
		LastReport *int64 `json:"last_report"`
		Heard      bool
		Problems   []struct {
			StartedAt            int64  `json:"started_at"`
			EndedAt              *int64 `json:"ended_at"`
			Kind, Headline, Seen string
			Status, Layer        *string
		}
		Gaps []struct {
			StartedAt int64  `json:"started_at"`
			EndedAt   *int64 `json:"ended_at"`
			Reason    string
		}
	}
}

func TestDeviceReport(t *testing.T) {
	f := newFixture(t, fixtureOpts{auth: true})
	id, key := f.addDevice(" MacBook ")
	now := time.Now().UnixMilli()
	min := int64(60_000)
	body := map[string]any{"v": 1, "app": "EndPlot 1.0", "problems": []any{
		map[string]any{"started_at": now - 60*min, "ended_at": now - 50*min, "kind": "outage", "status": "fault", "layer": "wifi", "headline": "weak\nsignal"},
		map[string]any{"started_at": now - 5*min, "ended_at": nil, "kind": "outage", "status": "suspect", "layer": "quantum", "headline": strings.Repeat("é", 600)},
		map[string]any{"started_at": now + 60*min, "ended_at": nil, "kind": "outage"},            // in the future
		map[string]any{"started_at": now - 5*min, "ended_at": now - 6*min, "kind": "outage"},     // ends before it starts
		map[string]any{"started_at": now - 9*min, "ended_at": now - 8*min, "kind": "apocalypse"}, // unknown kind
		map[string]any{"started_at": "yesterday"},
	}, "gaps": []any{
		map[string]any{"started_at": now - 40*min, "ended_at": now - 30*min, "reason": "asleep"},
		map[string]any{"started_at": now - 40*min, "reason": ""},
	}}
	code, out, _ := f.report(key, body)
	if code != 200 || !strings.Contains(out, `"device":"MacBook"`) || !strings.Contains(out, `"skipped":5`) {
		t.Fatalf("report: %d %s", code, out)
	}
	var got devicesReply
	f.getJSON("/api/devices", &got)
	if len(got.Devices) != 1 {
		t.Fatalf("devices: %+v", got)
	}
	d := got.Devices[0]
	if d.ID != id || d.Name != "MacBook" || d.App != "EndPlot 1.0" || !d.Heard || d.LastReport == nil || len(d.Problems) != 2 || len(d.Gaps) != 1 {
		t.Fatalf("device: %+v", d)
	}
	open, ended := d.Problems[0], d.Problems[1]
	if open.EndedAt != nil || open.Layer != nil || *open.Status != "suspect" || len([]rune(open.Headline)) != 500 || open.Seen != "unknown" {
		t.Errorf("open problem: %+v", open)
	}
	if ended.EndedAt == nil || *ended.Layer != "wifi" || ended.Headline != "weak signal" {
		t.Errorf("ended problem: %+v", ended)
	}
	_, raw := f.do("GET", "/api/devices", "", nil)
	if strings.Contains(string(raw), key) {
		t.Error("the key is served again")
	}
}

func TestDeviceKeyScope(t *testing.T) {
	f := newFixture(t, fixtureOpts{auth: true})
	id, key := f.addDevice("MacBook")
	for _, path := range []string{"/api/targets", "/api/devices"} {
		req, _ := http.NewRequest("GET", f.ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("GET %s with a device key: %d, want 401", path, resp.StatusCode)
		}
	}
	// the login is not a key
	if resp, _ := f.postJSON("/api/devices/report", map[string]any{"v": 1}); resp.StatusCode != 401 {
		t.Errorf("report with the login: %d, want 401", resp.StatusCode)
	}
	code, _, h := f.report("", map[string]any{"v": 1})
	if code != 401 || strings.HasPrefix(h.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("no key: %d %v", code, h)
	}
	if code, _, _ := f.report(key, map[string]any{"v": 1}); code != 200 {
		t.Errorf("good key: %d", code)
	}
	if resp, _ := f.do("DELETE", "/api/devices/"+itoa(id), "", nil); resp.StatusCode != 204 {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if resp, _ := f.do("DELETE", "/api/devices/"+itoa(id), "", nil); resp.StatusCode != 404 {
		t.Errorf("second delete: %d", resp.StatusCode)
	}
	if code, _, _ := f.report(key, map[string]any{"v": 1}); code != 401 {
		t.Errorf("removed device's key: %d, want 401", code)
	}
}

// A device with a stale key keeps trying; the person at that address must still be able to log in.
func TestWrongKeysDoNotLockOutTheLogin(t *testing.T) {
	f := newFixture(t, fixtureOpts{auth: true})
	limited := false
	for range 10 {
		code, _, h := f.report("pwd_wrong", map[string]any{"v": 1})
		if code == 429 && h.Get("Retry-After") != "" {
			limited = true
		}
	}
	if !limited {
		t.Error("guessing keys is not limited")
	}
	if resp, _ := f.do("GET", "/api/targets", "", nil); resp.StatusCode != 200 {
		t.Errorf("login after wrong keys: %d", resp.StatusCode)
	}
}

func TestDeviceReportLimits(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	_, key := f.addDevice("MacBook")
	if code, _, _ := f.report(key, `{"v":1,"app":"`+strings.Repeat("x", 1<<20)+`"}`); code != 413 {
		t.Errorf("oversized: %d, want 413", code)
	}
	for _, bad := range []string{`{"v":2}`, `nonsense`, `{}`} {
		if code, _, _ := f.report(key, bad); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	// a month offline: more than fits one ordinary API body
	now := time.Now().UnixMilli()
	var ps []any
	for i := range int64(2100) {
		ps = append(ps, map[string]any{"started_at": now - (2200-i)*60_000, "ended_at": now - (2200-i)*60_000 + 1000, "kind": "brief", "status": nil, "layer": nil, "headline": strings.Repeat("h", 100)})
	}
	if code, out, _ := f.report(key, map[string]any{"v": 1, "problems": ps}); code != 200 || !strings.Contains(out, `"skipped":100`) {
		t.Errorf("large report: %d %s", code, out)
	}
	var got devicesReply
	f.getJSON("/api/devices", &got)
	if ps := got.Devices[0].Problems; len(ps) != 20 || ps[0].StartedAt != now-101*60_000 {
		t.Errorf("want the 20 newest, got %d from %+v", len(ps), ps[0])
	}
}

func TestDeviceNames(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	for _, bad := range []string{"", "   ", strings.Repeat("x", 61), "a\nb"} {
		if resp, _ := f.postJSON("/api/devices", map[string]string{"name": bad}); resp.StatusCode != 400 {
			t.Errorf("name %q: %d, want 400", bad, resp.StatusCode)
		}
	}
	f.addDevice("Mac")
	if resp, _ := f.postJSON("/api/devices", map[string]string{"name": "mac"}); resp.StatusCode != 409 {
		t.Errorf("taken name: %d, want 409", resp.StatusCode)
	}
	for i := range int64(19) {
		f.addDevice("d" + itoa(i))
	}
	if resp, b := f.postJSON("/api/devices", map[string]string{"name": "one too many"}); resp.StatusCode != 400 || errMsg(b) == "" {
		t.Errorf("21st device: %d", resp.StatusCode)
	}
}
