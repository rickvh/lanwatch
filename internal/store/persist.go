package store

import (
	"database/sql"
	"fmt"
	"log"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, no cgo
)

const schema = `
CREATE TABLE IF NOT EXISTS settings    (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS iface_desc  (name TEXT PRIMARY KEY, description TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_desc (mac TEXT PRIMARY KEY, description TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans       (iface TEXT PRIMARY KEY, last_scan INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
	iface TEXT NOT NULL, key TEXT NOT NULL, ip TEXT NOT NULL, hostname TEXT NOT NULL,
	first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, present INTEGER NOT NULL,
	PRIMARY KEY (iface, key));
CREATE TABLE IF NOT EXISTS ports (
	iface TEXT NOT NULL, key TEXT NOT NULL, port INTEGER NOT NULL,
	open INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (iface, key, port));
CREATE TABLE IF NOT EXISTS rules (
	id INTEGER PRIMARY KEY, position INTEGER NOT NULL, source TEXT NOT NULL, dest TEXT NOT NULL,
	proto TEXT NOT NULL, ports TEXT NOT NULL, action TEXT NOT NULL, comment TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS probes (iface TEXT PRIMARY KEY, data TEXT NOT NULL);
`

// Open returns a Store persisted in the SQLite database at path, creating it
// if needed and loading any existing data.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; keeps access serialized
	s := New()
	s.db = db
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init database %s: %w", path, err)
	}
	if err := s.load(); err != nil {
		db.Close()
		return nil, fmt.Errorf("load database %s: %w", path, err)
	}
	return s, nil
}

// Close closes the database, if any.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) load() error {
	loadDesc := func(q string, m map[string]string) error {
		rows, err := s.db.Query(q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			m[k] = v
		}
		return rows.Err()
	}
	if err := loadDesc(`SELECT name, description FROM iface_desc`, s.ifaceDesc); err != nil {
		return err
	}
	if err := s.loadPolicy(); err != nil {
		return err
	}
	if err := loadDesc(`SELECT mac, description FROM device_desc`, s.devDesc); err != nil {
		return err
	}

	rows, err := s.db.Query(`SELECT iface, last_scan FROM scans`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var iface string
		var t int64
		if err := rows.Scan(&iface, &t); err != nil {
			rows.Close()
			return err
		}
		s.net(iface).lastScan = time.Unix(0, t)
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT iface, key, ip, hostname, first_seen, last_seen, present FROM devices`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var iface, key string
		var d device
		var first, last int64
		if err := rows.Scan(&iface, &key, &d.ip, &d.hostname, &first, &last, &d.present); err != nil {
			rows.Close()
			return err
		}
		d.first, d.last = time.Unix(0, first), time.Unix(0, last)
		d.ports = map[int]*port{}
		s.net(iface).devices[key] = &d
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT iface, key, port, open, last_seen FROM ports`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var iface, key string
		var num int
		var p port
		var last int64
		if err := rows.Scan(&iface, &key, &num, &p.open, &last); err != nil {
			return err
		}
		p.last = time.Unix(0, last)
		if d := s.net(iface).devices[key]; d != nil {
			d.ports[num] = &p
		}
	}
	return rows.Err()
}

// net returns the table of iface, creating it. Caller holds the lock (or is single-threaded).
func (s *Store) net(iface string) *network {
	n := s.nets[iface]
	if n == nil {
		n = &network{devices: map[string]*device{}}
		s.nets[iface] = n
	}
	return n
}

// Setting returns a persisted setting; ok is false if it was never saved.
func (s *Store) Setting(key string) (value string, ok bool) {
	if s.db == nil {
		return "", false
	}
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if err != nil {
		if err != sql.ErrNoRows {
			log.Printf("store: read setting %s: %v", key, err)
		}
		return "", false
	}
	return value, true
}

// SaveSetting persists a setting.
func (s *Store) SaveSetting(key, value string) {
	s.exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
}

// exec runs a write statement; persistence errors are logged, not fatal.
func (s *Store) exec(q string, args ...any) {
	if s.db == nil {
		return
	}
	if _, err := s.db.Exec(q, args...); err != nil {
		log.Printf("store: %v", err)
	}
}

func (s *Store) saveDesc(table, col, key, desc string) {
	if desc == "" {
		s.exec(`DELETE FROM `+table+` WHERE `+col+` = ?`, key)
		return
	}
	s.exec(`INSERT INTO `+table+` (`+col+`, description) VALUES (?, ?) ON CONFLICT(`+col+`) DO UPDATE SET description = excluded.description`, key, desc)
}

// persistScan writes the state of iface after a scan. Caller holds the lock.
func (s *Store) persistScan(iface string, n *network) {
	if s.db == nil {
		return
	}
	err := func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`INSERT INTO scans (iface, last_scan) VALUES (?, ?) ON CONFLICT(iface) DO UPDATE SET last_scan = excluded.last_scan`, iface, n.lastScan.UnixNano()); err != nil {
			return err
		}
		for key, d := range n.devices {
			if _, err := tx.Exec(`INSERT INTO devices (iface, key, ip, hostname, first_seen, last_seen, present) VALUES (?,?,?,?,?,?,?)
				ON CONFLICT(iface, key) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname, last_seen=excluded.last_seen, present=excluded.present`,
				iface, key, d.ip, d.hostname, d.first.UnixNano(), d.last.UnixNano(), d.present); err != nil {
				return err
			}
			for num, p := range d.ports {
				if _, err := tx.Exec(`INSERT INTO ports (iface, key, port, open, last_seen) VALUES (?,?,?,?,?)
					ON CONFLICT(iface, key, port) DO UPDATE SET open=excluded.open, last_seen=excluded.last_seen`,
					iface, key, num, p.open, p.last.UnixNano()); err != nil {
					return err
				}
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		log.Printf("store: save scan of %s: %v", iface, err)
	}
}
