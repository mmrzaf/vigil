package journal

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Reader reads a journal in order while its writer goes on appending.
type Reader struct {
	folder string
	after  uint64

	file   *os.File
	lines  *bufio.Reader
	offset int64
	name   string
}

// OpenReader returns a reader that starts behind the given entry.
func OpenReader(folder string, after uint64) *Reader { return &Reader{folder: folder, after: after} }

// Next returns up to limit entries that are safely on disk, or none when the
// reader has caught up. After old entries were removed it goes on with the
// first that is left.
func (r *Reader) Next(limit int) ([]Signed, error) {
	found, err := r.next(limit)
	if err != nil && r.file != nil {
		// Somebody may have changed the file. The writer puts it right, and
		// the next try finds it again.
		r.file.Close()
		r.file = nil
	}
	return found, err
}

func (r *Reader) next(limit int) ([]Signed, error) {
	head, err := readHead(r.folder)
	if err != nil {
		return nil, err
	}
	var found []Signed
	for len(found) < limit && r.after < head.Seq {
		if r.file == nil {
			if err := r.open(); err != nil {
				return found, err
			}
			if r.file == nil {
				return found, nil
			}
		}
		line, err := r.lines.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			// A partial line is read again from its start next time.
			if _, err := r.file.Seek(r.offset, io.SeekStart); err != nil {
				return found, fmt.Errorf("read the journal: %w", err)
			}
			r.lines.Reset(r.file)
			more, err := r.advance()
			if err != nil || !more {
				return found, err
			}
			continue
		}
		if err != nil {
			return found, fmt.Errorf("read the journal: %w", err)
		}
		r.offset += int64(len(line))
		signed, err := parseLine(line)
		if err != nil {
			return found, fmt.Errorf("read the journal after entry %d: %w", r.after, err)
		}
		var number struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal(signed.Payload, &number); err != nil {
			return found, fmt.Errorf("read the journal after entry %d: %w", r.after, err)
		}
		if number.Seq <= r.after {
			continue
		}
		r.after = number.Seq
		found = append(found, signed)
	}
	return found, nil
}

// open opens the segment that holds the next entry.
func (r *Reader) open() error {
	segments, err := listSegments(r.folder)
	if err != nil || len(segments) == 0 {
		return err
	}
	pick := segments[0]
	for _, s := range segments {
		if s.first <= r.after+1 {
			pick = s
		}
	}
	return r.use(pick.name)
}

// advance moves to the segment after the current one, if there is one, or to
// the file that took the current one's place.
func (r *Reader) advance() (bool, error) {
	segments, err := listSegments(r.folder)
	if err != nil {
		return false, err
	}
	there, err := os.Stat(filepath.Join(r.folder, r.name))
	if err == nil {
		open, err := r.file.Stat()
		if err != nil {
			return false, fmt.Errorf("read the journal: %w", err)
		}
		if !os.SameFile(there, open) {
			return true, r.use(r.name)
		}
	}
	for _, s := range segments {
		if s.name > r.name {
			return true, r.use(s.name)
		}
	}
	return false, nil
}

func (r *Reader) use(name string) error {
	file, err := os.Open(filepath.Join(r.folder, name))
	if err != nil {
		return fmt.Errorf("open the journal: %w", err)
	}
	if r.file != nil {
		r.file.Close()
	}
	r.file, r.name, r.offset = file, name, 0
	r.lines = bufio.NewReader(file)
	return nil
}

// Close closes the reader.
func (r *Reader) Close() error {
	if r.file == nil {
		return nil
	}
	return r.file.Close()
}
