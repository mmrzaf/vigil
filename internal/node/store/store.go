// Package store keeps the copies of journals a node holds, and the stories
// built from them.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	_ "modernc.org/sqlite" // The database driver.

	"github.com/mmrzaf/vigil/internal/identity"
	"github.com/mmrzaf/vigil/internal/journal"
	"github.com/mmrzaf/vigil/internal/story"
)

// schema is made in place: nothing has been released that would have to be
// brought along. A different version starts over from the journals.
const (
	schemaVersion = 1
	schema        = `
CREATE TABLE entries (
	journal   TEXT    NOT NULL,
	seq       INTEGER NOT NULL CHECK (seq > 0),
	at        INTEGER NOT NULL, -- nanoseconds since 1970, UTC
	payload   BLOB    NOT NULL,
	signature BLOB    NOT NULL,
	hash      BLOB    NOT NULL CHECK (length(hash) = 32),
	PRIMARY KEY (journal, seq)
) WITHOUT ROWID;
CREATE INDEX entries_by_time ON entries (at);

-- How far each journal has been read into stories.
CREATE TABLE positions (
	journal TEXT    PRIMARY KEY,
	seq     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE stories (
	host TEXT    NOT NULL,
	id   TEXT    NOT NULL,
	last INTEGER NOT NULL,
	body TEXT    NOT NULL CHECK (json_valid(body)),
	PRIMARY KEY (host, id)
) WITHOUT ROWID;
CREATE INDEX stories_by_time ON stories (last);

-- What this node knows and nobody else needs: messages it sent, the latest
-- statements, when the last digest went out.
CREATE TABLE notes (
	name TEXT PRIMARY KEY,
	body TEXT NOT NULL CHECK (json_valid(body))
) WITHOUT ROWID;
`
)

// Store is a node's database.
type Store struct {
	db *sql.DB

	mu      sync.Mutex
	changed chan struct{}
}

// Open opens or makes a store. A reader can open one while a node uses it.
func Open(ctx context.Context, path string, readOnly bool) (*Store, error) {
	query := url.Values{"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"}}
	if readOnly {
		query.Set("mode", "ro")
	} else {
		query.Add("_pragma", "journal_mode(WAL)")
		query.Add("_pragma", "synchronous(FULL)")
		query.Set("_txlock", "immediate")
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: path, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, fmt.Errorf("open the node's store: %w", err)
	}
	db.SetMaxOpenConns(4)
	s := &Store{db: db, changed: make(chan struct{})}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("open the node's store: %w", err)
	}
	switch {
	case version == schemaVersion:
	case version == 0 && !readOnly:
		if err := s.create(ctx); err != nil {
			db.Close()
			return nil, err
		}
	default:
		db.Close()
		return nil, fmt.Errorf("the node's store has version %d and this Vigil needs %d; remove %s and it is built again from the other nodes", version, schemaVersion, path)
	}
	return s, nil
}

func (s *Store) create(ctx context.Context) error {
	return s.within(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return fmt.Errorf("make the node's store: %w", err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
			return fmt.Errorf("make the node's store: %w", err)
		}
		return nil
	})
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) within(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin a change: %w", err)
	}
	if err := work(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("keep a change: %w", err)
	}
	return nil
}

// Changed returns a channel that is closed at the next change to the entries.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

func (s *Store) announce() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.changed)
	s.changed = make(chan struct{})
}

// Head returns the end of a journal's copy.
func (s *Store) Head(ctx context.Context, id identity.ID) (journal.Head, error) {
	var (
		seq  int64
		hash []byte
	)
	err := s.db.QueryRowContext(ctx, "SELECT seq, hash FROM entries WHERE journal = ? ORDER BY seq DESC LIMIT 1", string(id)).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return journal.Head{}, nil
	}
	if err != nil {
		return journal.Head{}, fmt.Errorf("read the end of a journal: %w", err)
	}
	return journal.Head{Seq: uint64(seq), Hash: journal.Hash(hash)}, nil
}

// Heads returns the end of every journal the store has.
func (s *Store) Heads(ctx context.Context) (map[identity.ID]uint64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT journal, max(seq) FROM entries GROUP BY journal")
	if err != nil {
		return nil, fmt.Errorf("read the ends of the journals: %w", err)
	}
	defer rows.Close()
	heads := map[identity.ID]uint64{}
	for rows.Next() {
		var (
			id  string
			seq int64
		)
		if err := rows.Scan(&id, &seq); err != nil {
			return nil, fmt.Errorf("read the ends of the journals: %w", err)
		}
		heads[identity.ID(id)] = uint64(seq)
	}
	return heads, rows.Err()
}

// Taken is what became of entries that were offered.
type Taken struct {
	// Added is how many were new.
	Added int
	Head  journal.Head
	// Missing is set when entries are missing before those offered.
	Missing bool
	// Forked is proof that a journal was rewritten: an entry that does not
	// fit what its writer signed before.
	Forked *journal.Signed
}

// Take adds entries that continue a journal. Every entry is checked, whoever
// brought it. restart allows a gap, for when the entries in between no longer
// exist anywhere. Entries that fill an older gap are taken too, so a peer
// cannot make a valid range disappear by offering a tail first.
func (s *Store) Take(ctx context.Context, id identity.ID, offered []journal.Signed, restart bool) (Taken, error) {
	var taken Taken
	err := s.within(ctx, func(tx *sql.Tx) error {
		taken = Taken{}
		head, err := headIn(ctx, tx, id)
		if err != nil {
			return err
		}
		insert, err := tx.PrepareContext(ctx, "INSERT INTO entries (journal, seq, at, payload, signature, hash) VALUES (?, ?, ?, ?, ?, ?)")
		if err != nil {
			return fmt.Errorf("add entries: %w", err)
		}
		defer insert.Close()
		// Filling a gap below the head must make readers come back for it.
		var backfillMin uint64
		rewindPosition := func() error {
			if backfillMin == 0 {
				return nil
			}
			before := int64(backfillMin - 1)
			if _, err := tx.ExecContext(ctx,
				"UPDATE positions SET seq = ? WHERE journal = ? AND seq > ?",
				before, string(id), before); err != nil {
				return fmt.Errorf("rewind how far a journal was read: %w", err)
			}
			return nil
		}
		for i, signed := range offered {
			entry, err := journal.Open(id, signed)
			if err != nil {
				return err
			}
			hash := signed.Hash()
			if entry.Seq > head.Seq {
				_, next, err := journal.Follow(id, head, signed)
				if errors.Is(err, journal.ErrGap) && restart && i == 0 {
					_, next, err = journal.Follow(id, journal.Head{}, signed)
					restart = false
				}
				switch {
				case errors.Is(err, journal.ErrGap):
					taken.Missing = true
					taken.Head = head
					return rewindPosition()
				case errors.Is(err, journal.ErrForked):
					taken.Forked = &signed
					taken.Head = head
					return rewindPosition()
				case err != nil:
					return err
				}
				if _, err := insert.ExecContext(ctx, string(id), int64(entry.Seq), entry.At.UnixNano(), signed.Payload, signed.Signature, next.Hash[:]); err != nil {
					return fmt.Errorf("add an entry: %w", err)
				}
				head = next
				taken.Added++
				continue
			}
			// At or below the end: an old number is only harmless with the
			// old content. A missing one is either older than what was kept
			// or fills a gap; either way it must fit its neighbours.
			known, ok, err := storedHash(ctx, tx, id, entry.Seq)
			if err != nil {
				return err
			}
			if ok {
				if known != hash {
					taken.Forked = &signed
					taken.Head = head
					return rewindPosition()
				}
				continue
			}
			if entry.Seq > 1 && !entry.Resumes {
				prev, ok, err := storedHash(ctx, tx, id, entry.Seq-1)
				if err != nil {
					return err
				}
				if ok && entry.Prev != prev {
					taken.Forked = &signed
					taken.Head = head
					return rewindPosition()
				}
			}
			next, ok, err := storedEntry(ctx, tx, id, entry.Seq+1)
			if err != nil {
				return err
			}
			if ok && !next.Resumes && next.Prev != hash {
				taken.Forked = &signed
				taken.Head = head
				return rewindPosition()
			}
			if _, err := insert.ExecContext(ctx, string(id), int64(entry.Seq), entry.At.UnixNano(), signed.Payload, signed.Signature, hash[:]); err != nil {
				return fmt.Errorf("add an entry: %w", err)
			}
			taken.Added++
			if entry.Seq <= head.Seq && (backfillMin == 0 || entry.Seq < backfillMin) {
				backfillMin = entry.Seq
			}
		}
		if err := rewindPosition(); err != nil {
			return err
		}
		taken.Head = head
		return nil
	})
	if err != nil {
		return Taken{}, err
	}
	if taken.Added > 0 {
		s.announce()
	}
	return taken, nil
}

// storedHash returns the hash the store has under a number, and whether it
// has an entry there.
func storedHash(ctx context.Context, tx *sql.Tx, id identity.ID, seq uint64) (journal.Hash, bool, error) {
	var known []byte
	err := tx.QueryRowContext(ctx, "SELECT hash FROM entries WHERE journal = ? AND seq = ?", string(id), int64(seq)).Scan(&known)
	if errors.Is(err, sql.ErrNoRows) {
		return journal.Hash{}, false, nil
	}
	if err != nil {
		return journal.Hash{}, false, fmt.Errorf("compare an entry: %w", err)
	}
	return journal.Hash(known), true, nil
}

func storedEntry(ctx context.Context, tx *sql.Tx, id identity.ID, seq uint64) (journal.Entry, bool, error) {
	var payload []byte
	err := tx.QueryRowContext(ctx, "SELECT payload FROM entries WHERE journal = ? AND seq = ?", string(id), int64(seq)).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return journal.Entry{}, false, nil
	}
	if err != nil {
		return journal.Entry{}, false, fmt.Errorf("compare an entry: %w", err)
	}
	var entry journal.Entry
	if err := json.Unmarshal(payload, &entry); err != nil {
		return journal.Entry{}, false, fmt.Errorf("read an entry: %w", err)
	}
	return entry, true, nil
}

func headIn(ctx context.Context, tx *sql.Tx, id identity.ID) (journal.Head, error) {
	var (
		seq  int64
		hash []byte
	)
	err := tx.QueryRowContext(ctx, "SELECT seq, hash FROM entries WHERE journal = ? ORDER BY seq DESC LIMIT 1", string(id)).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return journal.Head{}, nil
	}
	if err != nil {
		return journal.Head{}, fmt.Errorf("read the end of a journal: %w", err)
	}
	return journal.Head{Seq: uint64(seq), Hash: journal.Hash(hash)}, nil
}

// After returns a journal's entries behind a number, and whether the first of
// them is the earliest the store has.
func (s *Store) After(ctx context.Context, id identity.ID, seq uint64, limit int) (entries []journal.Signed, earliest bool, err error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT payload, signature, seq = (SELECT min(seq) FROM entries WHERE journal = ?1)
FROM entries WHERE journal = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3`, string(id), int64(seq), limit)
	if err != nil {
		return nil, false, fmt.Errorf("read entries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			signed journal.Signed
			first  bool
		)
		if err := rows.Scan(&signed.Payload, &signed.Signature, &first); err != nil {
			return nil, false, fmt.Errorf("read entries: %w", err)
		}
		earliest = earliest || first
		entries = append(entries, signed)
	}
	return entries, earliest, rows.Err()
}

// Between calls visit for a journal's entries in a span of time, in order,
// until it returns false.
func (s *Store) Between(ctx context.Context, id identity.ID, from, to time.Time, visit func(journal.Entry) (bool, error)) error {
	rows, err := s.db.QueryContext(ctx,
		"SELECT payload FROM entries WHERE journal = ? AND at >= ? AND at < ? ORDER BY seq", string(id), from.UnixNano(), to.UnixNano())
	if err != nil {
		return fmt.Errorf("read entries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return fmt.Errorf("read entries: %w", err)
		}
		// The signature was checked when the entry was taken.
		var entry journal.Entry
		if err := json.Unmarshal(payload, &entry); err != nil {
			return fmt.Errorf("read an entry: %w", err)
		}
		more, err := visit(entry)
		if err != nil || !more {
			return err
		}
	}
	return rows.Err()
}

// Position returns how far a journal has been read into stories.
func (s *Store) Position(ctx context.Context, id identity.ID) (uint64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, "SELECT seq FROM positions WHERE journal = ?", string(id)).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read how far a journal was read: %w", err)
	}
	return uint64(seq), nil
}

// Tell records stories together with how far the journal was read for them,
// so that no entry is told twice or left out after a crash.
func (s *Store) Tell(ctx context.Context, id identity.ID, seq uint64, stories []*story.Story) error {
	return s.within(ctx, func(tx *sql.Tx) error {
		if err := putStories(ctx, tx, stories); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO positions (journal, seq) VALUES (?, ?) ON CONFLICT (journal) DO UPDATE SET seq = excluded.seq", string(id), int64(seq)); err != nil {
			return fmt.Errorf("record how far a journal was read: %w", err)
		}
		return nil
	})
}

func putStories(ctx context.Context, tx *sql.Tx, stories []*story.Story) error {
	for _, one := range stories {
		body, err := json.Marshal(one)
		if err != nil {
			return fmt.Errorf("encode a story: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO stories (host, id, last, body) VALUES (?, ?, ?, ?) ON CONFLICT (host, id) DO UPDATE SET last = excluded.last, body = excluded.body",
			one.Host, one.ID, one.Last.UnixNano(), string(body)); err != nil {
			return fmt.Errorf("record a story: %w", err)
		}
	}
	return nil
}

// Stories returns the stories that went on after a time, the latest first.
func (s *Store) Stories(ctx context.Context, since time.Time) ([]*story.Story, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT body FROM stories WHERE last >= ? ORDER BY last DESC, host, id", since.UnixNano())
	if err != nil {
		return nil, fmt.Errorf("read the stories: %w", err)
	}
	defer rows.Close()
	var stories []*story.Story
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, fmt.Errorf("read the stories: %w", err)
		}
		one := &story.Story{}
		if err := json.Unmarshal([]byte(body), one); err != nil {
			return nil, fmt.Errorf("read a story: %w", err)
		}
		stories = append(stories, one)
	}
	return stories, rows.Err()
}

// SetNote keeps something only this node needs.
func (s *Store) SetNote(ctx context.Context, name string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode a note: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		"INSERT INTO notes (name, body) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET body = excluded.body", name, string(body)); err != nil {
		return fmt.Errorf("keep a note: %w", err)
	}
	return nil
}

// Note reads a note. It reports false when there is none.
func (s *Store) Note(ctx context.Context, name string, into any) (bool, error) {
	var body string
	err := s.db.QueryRowContext(ctx, "SELECT body FROM notes WHERE name = ?", name).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read a note: %w", err)
	}
	if err := json.Unmarshal([]byte(body), into); err != nil {
		return false, fmt.Errorf("read a note: %w", err)
	}
	return true, nil
}

// Forget removes entries and stories from before a time. The end of every
// journal stays, so that what follows can still be checked, and so does all
// of the journal in keep: the owner's decisions do not expire.
func (s *Store) Forget(ctx context.Context, before time.Time, keep identity.ID) (int, error) {
	removed := 0
	err := s.within(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
DELETE FROM entries WHERE at < ? AND journal <> ?
	AND seq < (SELECT max(later.seq) FROM entries AS later WHERE later.journal = entries.journal)`, before.UnixNano(), string(keep))
		if err != nil {
			return fmt.Errorf("remove old entries: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("remove old entries: %w", err)
		}
		removed = int(count)
		if _, err := tx.ExecContext(ctx, "DELETE FROM stories WHERE last < ?", before.UnixNano()); err != nil {
			return fmt.Errorf("remove old stories: %w", err)
		}
		return nil
	})
	return removed, err
}
