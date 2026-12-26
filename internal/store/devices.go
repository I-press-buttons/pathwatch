package store

import (
	"database/sql"
	"errors"
	"time"
)

// Device is a computer that reports its own problems.
type Device struct {
	ID         int64
	Name       string
	App        string // what reports, e.g. "EndPlot 1.0"
	CreatedAt  time.Time
	LastReport time.Time // zero until the first report
}

// DeviceProblem is one problem a device had. Start identifies it within the device.
type DeviceProblem struct {
	Start    time.Time
	End      *time.Time // nil while it goes on
	Kind     string     // outage | brief
	Status   string     // fault | suspect | ""
	Layer    string     // system | wifi | gateway | internet | dns | http | ""
	Headline string
}

// DeviceGap is a time a device was not watching.
type DeviceGap struct {
	Start  time.Time
	End    *time.Time // nil while it goes on
	Reason string
}

const deviceCols = `id, name, app, created_at, last_report`

func scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var created int64
	var last sql.NullInt64
	if err := sc.Scan(&d.ID, &d.Name, &d.App, &created, &last); err != nil {
		return d, err
	}
	d.CreatedAt = fromUs(created)
	if last.Valid {
		d.LastReport = fromUs(last.Int64)
	}
	return d, nil
}

// CreateDevice adds a device. It returns ErrDuplicate if the name is taken, in any case.
func (s *Store) CreateDevice(name string, keyHash []byte, now time.Time) (Device, error) {
	d := Device{Name: name, CreatedAt: now.UTC()}
	err := s.exec(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE name=?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrDuplicate
		}
		res, err := tx.Exec(`INSERT INTO devices(name, key_hash, created_at) VALUES (?,?,?)`, name, keyHash, us(now))
		if err != nil {
			return err
		}
		d.ID, err = res.LastInsertId()
		return err
	})
	return d, err
}

// DeleteDevice removes a device, its key and what it reported (ErrNotFound for unknown ids).
func (s *Store) DeleteDevice(id int64) error {
	return s.exec(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM devices WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(`DELETE FROM device_problems WHERE device_id=?`, id); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM device_gaps WHERE device_id=?`, id)
		return err
	})
}

// Devices returns all devices by name.
func (s *Store) Devices() ([]Device, error) {
	rows, err := s.rdb.Query(`SELECT ` + deviceCols + ` FROM devices ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeviceByKey returns the device a key belongs to (ErrNotFound if none).
func (s *Store) DeviceByKey(keyHash []byte) (Device, error) {
	d, err := scanDevice(s.rdb.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE key_hash=?`, keyHash))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

func usOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return us(*t)
}

// SaveDeviceReport files what a device sent. An entry already known (same start) is updated. A
// report lists everything still going on, so a stored open entry it leaves out has ended: its
// end is unknown, and the previous report is the last time it was known to go on.
func (s *Store) SaveDeviceReport(id int64, app string, problems []DeviceProblem, gaps []DeviceGap, now time.Time) error {
	return s.exec(func(tx *sql.Tx) error {
		var last sql.NullInt64
		err := tx.QueryRow(`SELECT last_report FROM devices WHERE id=?`, id).Scan(&last)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound // removed while the report was on its way
		}
		if err != nil {
			return err
		}
		if last.Valid {
			for _, t := range []string{"device_problems", "device_gaps"} {
				if _, err := tx.Exec(`UPDATE `+t+` SET ended_at=MAX(started_at, ?) WHERE device_id=? AND ended_at IS NULL`, last.Int64, id); err != nil {
					return err
				}
			}
		}
		// Entries still going on are reopened by their row in the report.
		for _, p := range problems {
			if _, err := tx.Exec(`INSERT INTO device_problems(device_id, started_at, ended_at, kind, status, layer, headline) VALUES (?,?,?,?,?,?,?)
				ON CONFLICT(device_id, started_at) DO UPDATE SET ended_at=excluded.ended_at, kind=excluded.kind, status=excluded.status, layer=excluded.layer, headline=excluded.headline`,
				id, us(p.Start), usOrNil(p.End), p.Kind, p.Status, p.Layer, p.Headline); err != nil {
				return err
			}
		}
		for _, g := range gaps {
			if _, err := tx.Exec(`INSERT INTO device_gaps(device_id, started_at, ended_at, reason) VALUES (?,?,?,?)
				ON CONFLICT(device_id, started_at) DO UPDATE SET ended_at=excluded.ended_at, reason=excluded.reason`,
				id, us(g.Start), usOrNil(g.End), g.Reason); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`UPDATE devices SET app=?, last_report=? WHERE id=?`, app, us(now), id)
		return err
	})
}

// DeviceProblems returns a device's problems that were going on after since, newest first.
func (s *Store) DeviceProblems(id int64, since time.Time, limit int) ([]DeviceProblem, error) {
	rows, err := s.rdb.Query(`SELECT started_at, ended_at, kind, status, layer, headline FROM device_problems
		WHERE device_id=? AND (ended_at IS NULL OR ended_at>=?) ORDER BY started_at DESC LIMIT ?`, id, us(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceProblem
	for rows.Next() {
		var p DeviceProblem
		var st int64
		var end sql.NullInt64
		if err := rows.Scan(&st, &end, &p.Kind, &p.Status, &p.Layer, &p.Headline); err != nil {
			return nil, err
		}
		p.Start, p.End = fromUs(st), timeOrNil(end)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeviceGaps returns the times a device was not watching that reach past since, oldest first.
func (s *Store) DeviceGaps(id int64, since time.Time) ([]DeviceGap, error) {
	rows, err := s.rdb.Query(`SELECT started_at, ended_at, reason FROM device_gaps
		WHERE device_id=? AND (ended_at IS NULL OR ended_at>=?) ORDER BY started_at`, id, us(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceGap
	for rows.Next() {
		var g DeviceGap
		var st int64
		var end sql.NullInt64
		if err := rows.Scan(&st, &end, &g.Reason); err != nil {
			return nil, err
		}
		g.Start, g.End = fromUs(st), timeOrNil(end)
		out = append(out, g)
	}
	return out, rows.Err()
}

func timeOrNil(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromUs(v.Int64)
	return &t
}
