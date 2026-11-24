// Package history compares each analysis with the one before, and keeps a
// trend of finding counts. With a file it survives restarts, so a new run
// knows what was already reported.
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// Brief is what history keeps of a finding.
type Brief struct {
	Fingerprint string            `json:"fingerprint"`
	RuleID      string            `json:"ruleID"`
	Title       string            `json:"title"`
	Severity    findings.Severity `json:"severity"`
	Target      string            `json:"target"`
	Namespace   string            `json:"namespace,omitempty"`
}

// Briefs returns the findings that count (not suppressed), worst first.
func Briefs(fs []findings.Finding) []Brief {
	out := []Brief{}
	for _, f := range fs {
		if f.Suppressed != nil {
			continue
		}
		out = append(out, Brief{Fingerprint: f.Fingerprint, RuleID: f.RuleID, Title: f.Title, Severity: f.Severity,
			Target: f.Target, Namespace: f.Namespace})
	}
	sortBriefs(out)
	return out
}

func sortBriefs(bs []Brief) {
	sort.SliceStable(bs, func(i, j int) bool {
		a, b := bs[i], bs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Namespace < b.Namespace
	})
}

// Change is what differs between two analyses.
type Change struct {
	// New findings were not in the previous analysis; Resolved ones are no
	// longer reported (fixed, or suppressed since).
	New      []Brief `json:"new"`
	Resolved []Brief `json:"resolved"`
}

// Empty reports whether nothing changed.
func (c Change) Empty() bool { return len(c.New) == 0 && len(c.Resolved) == 0 }

// Diff compares two sets of findings by fingerprint.
func Diff(prev, cur []Brief) Change {
	before := map[string]bool{}
	for _, b := range prev {
		before[b.Fingerprint] = true
	}
	now := map[string]bool{}
	c := Change{New: []Brief{}, Resolved: []Brief{}}
	for _, b := range cur {
		now[b.Fingerprint] = true
		if !before[b.Fingerprint] {
			c.New = append(c.New, b)
		}
	}
	for _, b := range prev {
		if !now[b.Fingerprint] {
			c.Resolved = append(c.Resolved, b)
		}
	}
	sortBriefs(c.New)
	sortBriefs(c.Resolved)
	return c
}

// Merge combines two changes in a row, older first, into what changed over
// both: a finding that appeared and then went away again (or the other way
// round) is in neither list.
func Merge(older, newer Change) Change {
	gone, back := map[string]bool{}, map[string]bool{}
	for _, b := range newer.Resolved {
		gone[b.Fingerprint] = true
	}
	for _, b := range newer.New {
		back[b.Fingerprint] = true
	}
	out := Change{New: []Brief{}, Resolved: []Brief{}}
	cancelled := map[string]bool{}
	for _, b := range older.New {
		if gone[b.Fingerprint] {
			cancelled[b.Fingerprint] = true
			continue
		}
		out.New = append(out.New, b)
	}
	for _, b := range older.Resolved {
		if back[b.Fingerprint] {
			cancelled[b.Fingerprint] = true
			continue
		}
		out.Resolved = append(out.Resolved, b)
	}
	add := func(list []Brief, bs []Brief) []Brief {
		seen := map[string]bool{}
		for _, b := range list {
			seen[b.Fingerprint] = true
		}
		for _, b := range bs {
			if !cancelled[b.Fingerprint] && !seen[b.Fingerprint] {
				seen[b.Fingerprint] = true
				list = append(list, b)
			}
		}
		return list
	}
	out.New = add(out.New, newer.New)
	out.Resolved = add(out.Resolved, newer.Resolved)
	sortBriefs(out.New)
	sortBriefs(out.Resolved)
	return out
}

// Entry is one analysis in the trend.
type Entry struct {
	At         time.Time      `json:"at"`
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	Suppressed int            `json:"suppressed"`
	New        int            `json:"new"`
	Resolved   int            `json:"resolved"`
}

// state is what the file holds.
type state struct {
	Version int `json:"version"`
	// Cluster is the cluster that was analysed; empty in files from before
	// it was kept.
	Cluster string  `json:"cluster,omitempty"`
	Entries []Entry `json:"entries"`
	// Last are the findings of the latest analysis.
	Last []Brief `json:"last"`
	// Known is false until an analysis has been recorded.
	Known bool `json:"known"`
}

const stateVersion = 1

// Store records analyses. It is safe for concurrent use.
type Store struct {
	file string
	max  int

	mu sync.Mutex
	st state
}

// Open returns a store keeping up to size entries, in file when it is not
// empty. A missing file starts an empty history.
func Open(file string, size int) (*Store, error) {
	if size <= 0 {
		return nil, errors.New("history: size must be positive")
	}
	s := &Store{file: file, max: size, st: state{Version: stateVersion, Entries: []Entry{}, Last: []Brief{}}}
	if file == "" {
		return s, nil
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("history: %s: %w", file, err)
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("history: %s has version %d; this Lift reads %d", file, st.Version, stateVersion)
	}
	if st.Entries == nil {
		st.Entries = []Entry{}
	}
	if st.Last == nil {
		st.Last = []Brief{}
	}
	if len(st.Entries) > size {
		st.Entries = st.Entries[len(st.Entries)-size:]
	}
	s.st = st
	return s, nil
}

// Record adds an analysis's findings and returns what changed since the
// last one recorded. The first analysis a store sees has no change: there
// is nothing to compare it with. So too the first of another cluster than
// the one before, which also starts a new trend. The file, if any, is
// written before Record returns; an error writing it is returned with the
// change, which still stands.
func (s *Store) Record(cluster string, at time.Time, fs []findings.Finding) (c Change, first bool, err error) {
	cur := Briefs(fs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Known && s.st.Cluster != "" && s.st.Cluster != cluster {
		s.st.Known, s.st.Entries = false, []Entry{}
	}
	s.st.Cluster = cluster
	first = !s.st.Known
	if first {
		c = Change{New: []Brief{}, Resolved: []Brief{}}
	} else {
		c = Diff(s.st.Last, cur)
	}
	e := Entry{At: at.UTC(), Total: len(cur), BySeverity: map[string]int{}, New: len(c.New), Resolved: len(c.Resolved)}
	for _, b := range cur {
		e.BySeverity[b.Severity.String()]++
	}
	for _, f := range fs {
		if f.Suppressed != nil {
			e.Suppressed++
		}
	}
	s.st.Entries = append(s.st.Entries, e)
	if len(s.st.Entries) > s.max {
		s.st.Entries = append([]Entry(nil), s.st.Entries[len(s.st.Entries)-s.max:]...)
	}
	s.st.Last, s.st.Known = cur, true
	return c, first, s.save()
}

// Entries returns the trend, oldest first.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.st.Entries...)
}

// save writes the file atomically: a reader never sees half of it.
func (s *Store) save() error {
	if s.file == "" {
		return nil
	}
	b, err := json.Marshal(s.st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.file), ".lift-history-*")
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	defer os.Remove(tmp.Name()) // after the rename, there is nothing to remove
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("history: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("history: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.file); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	return nil
}
