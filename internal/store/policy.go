package store

import (
	"encoding/json"
	"fmt"
	"log"

	"lanwatch/internal/policy"
)

// Rules returns the rules of source, in evaluation order.
func (s *Store) Rules(source string) []policy.Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []policy.Rule{}
	for _, r := range s.rules {
		if r.Source == source {
			out = append(out, r)
		}
	}
	return out
}

// AddRule validates r and appends it to the rules of its source.
func (s *Store) AddRule(r policy.Rule) (policy.Rule, error) {
	if err := r.Normalize(); err != nil {
		return r, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRuleID++
	r.ID = s.lastRuleID
	s.rules = append(s.rules, r)
	s.persistRules()
	return r, nil
}

// UpdateRule replaces the content of rule id (its source and position stay).
func (s *Store) UpdateRule(id int64, in policy.Rule) error {
	if err := in.Normalize(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.ruleIndex(id)
	if i < 0 {
		return fmt.Errorf("rule not found")
	}
	in.ID = id
	in.Source = s.rules[i].Source
	s.rules[i] = in
	s.persistRules()
	return nil
}

// DeleteRule removes rule id.
func (s *Store) DeleteRule(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.ruleIndex(id)
	if i < 0 {
		return fmt.Errorf("rule not found")
	}
	s.rules = append(s.rules[:i], s.rules[i+1:]...)
	s.persistRules()
	return nil
}

// MoveRule moves rule id one place up (earlier) or down among the rules of
// its source.
func (s *Store) MoveRule(id int64, up bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.ruleIndex(id)
	if i < 0 {
		return fmt.Errorf("rule not found")
	}
	step := 1
	if up {
		step = -1
	}
	for j := i + step; j >= 0 && j < len(s.rules); j += step {
		if s.rules[j].Source == s.rules[i].Source {
			s.rules[i], s.rules[j] = s.rules[j], s.rules[i]
			s.persistRules()
			return nil
		}
	}
	return nil // already first/last
}

func (s *Store) ruleIndex(id int64) int {
	for i, r := range s.rules {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// SetScanData records what the last scan of iface found, for policy checks.
func (s *Store) SetScanData(iface string, d policy.ScanData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes[iface] = d
	if s.db == nil {
		return
	}
	b, err := json.Marshal(d)
	if err != nil {
		log.Printf("store: %v", err)
		return
	}
	s.exec(`INSERT INTO probes (iface, data) VALUES (?, ?) ON CONFLICT(iface) DO UPDATE SET data = excluded.data`, iface, string(b))
}

// ScanData returns the probe results of the last scan of iface.
func (s *Store) ScanData(iface string) (policy.ScanData, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.probes[iface]
	return d, ok
}

// persistRules rewrites the rules table. Caller holds the lock.
func (s *Store) persistRules() {
	if s.db == nil {
		return
	}
	err := func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DELETE FROM rules`); err != nil {
			return err
		}
		for pos, r := range s.rules {
			if _, err := tx.Exec(`INSERT INTO rules (id, position, source, dest, proto, ports, action, comment) VALUES (?,?,?,?,?,?,?,?)`,
				r.ID, pos, r.Source, r.Dest, r.Proto, r.Ports, r.Action, r.Comment); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil {
		log.Printf("store: save rules: %v", err)
	}
}

func (s *Store) loadPolicy() error {
	rows, err := s.db.Query(`SELECT id, source, dest, proto, ports, action, comment FROM rules ORDER BY position`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r policy.Rule
		if err := rows.Scan(&r.ID, &r.Source, &r.Dest, &r.Proto, &r.Ports, &r.Action, &r.Comment); err != nil {
			rows.Close()
			return err
		}
		s.rules = append(s.rules, r)
		if r.ID > s.lastRuleID {
			s.lastRuleID = r.ID
		}
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT iface, data FROM probes`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var iface, data string
		if err := rows.Scan(&iface, &data); err != nil {
			return err
		}
		var d policy.ScanData
		if err := json.Unmarshal([]byte(data), &d); err != nil {
			log.Printf("store: ignoring stored scan data of %s: %v", iface, err)
			continue
		}
		s.probes[iface] = d
	}
	return rows.Err()
}
