package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"rocket-proxy/internal/rules"
)

// Store manages persisting RuleSet to a JSON file on disk.
type Store struct {
	path string
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Path() string {
	return s.path
}

// Load reads RuleSet from disk, creating a default config if missing.
func (s *Store) Load() (*rules.RuleSet, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			rs := rules.DefaultRuleSet()
			_ = s.Save(rs)
			return rs, nil
		}
		return nil, fmt.Errorf("read rules config: %w", err)
	}

	var rs rules.RuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse rules config: %w", err)
	}
	return &rs, nil
}

// Save writes RuleSet atomically to disk.
func (s *Store) Save(rs *rules.RuleSet) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal rules config: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	return os.Rename(tmp, s.path)
}
