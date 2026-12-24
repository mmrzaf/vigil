package journal

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mmrzaf/vigil/internal/identity"
)

const (
	headFile      = "head.json"
	segmentSuffix = ".entries"
	// segmentSize is when a new segment begins, so that old ones can go.
	segmentSize = 4 << 20
	folderMode  = 0o750
	fileMode    = 0o640
)

// Writer appends to a journal. Only one may be open for a folder.
type Writer struct {
	folder string
	key    ed25519.PrivateKey
	limit  int64

	mu      sync.Mutex
	head    Head
	segment *os.File
	size    int64
	broken  error
	damage  *Damage
	// resumes is set until the first entry after damage is written.
	resumes bool
	// rights are the folder's owner and mode.
	rights fs.FileInfo
}

// Damage says what was wrong with a journal that could not be continued.
type Damage struct {
	// Moved is where the damaged files were put.
	Moved string
	Cause error
}

// OpenWriter opens or starts a journal. An entry that was only half written
// when the power went is removed: nobody was told it existed. Any other damage
// moves the files aside, and the journal goes on with a number that no copy
// can have yet.
func OpenWriter(folder string, key ed25519.PrivateKey) (*Writer, *Damage, error) {
	return OpenWriterAfter(folder, key, 0)
}

// OpenWriterAfter is OpenWriter for somebody who knows from elsewhere how far
// the journal went. One that ends before that was cut or put back from an
// older copy.
func OpenWriterAfter(folder string, key ed25519.PrivateKey, seq uint64) (*Writer, *Damage, error) {
	if err := os.MkdirAll(folder, folderMode); err != nil {
		return nil, nil, fmt.Errorf("create the journal folder: %w", err)
	}
	rights, err := os.Stat(folder)
	if err != nil {
		return nil, nil, fmt.Errorf("open the journal folder: %w", err)
	}
	w := &Writer{folder: folder, key: key, limit: segmentSize, rights: rights}
	known, err := readHead(folder)
	if err != nil {
		return nil, nil, err
	}
	head, cause := w.recover()
	if end := max(known.Seq, seq); cause == nil && head.Seq < end {
		cause = fmt.Errorf("entries %d to %d are gone", head.Seq+1, end)
	}
	var damage *Damage
	if cause != nil {
		moved := besideFolder(folder)
		if err := os.Rename(folder, moved); err != nil {
			return nil, nil, fmt.Errorf("move the damaged journal: %w", err)
		}
		if err := makeFolder(folder, w.rights); err != nil {
			return nil, nil, err
		}
		damage = &Damage{Moved: moved, Cause: cause}
		if known.Seq > head.Seq {
			head = known
		}
		// Whatever is known of the end may be a little old, or wrong: copies
		// can have more. A journal has far fewer entries than seconds have
		// passed since 1970, unless it was damaged before.
		head.Seq = max(max(head.Seq, seq)+farAhead, uint64(time.Now().Unix()))
		w.resumes = true
	}
	w.head = head
	segments, err := listSegments(folder)
	if err != nil {
		return nil, nil, err
	}
	name := segmentName(head.Seq + 1)
	if len(segments) > 0 {
		name = segments[len(segments)-1].name
	}
	if err := w.openSegment(name); err != nil {
		return nil, nil, err
	}
	if err := w.publish(); err != nil {
		return nil, nil, err
	}
	return w, damage, nil
}

// farAhead is more than a journal grows between two looks at its end.
const farAhead = 1 << 20

func besideFolder(folder string) string {
	return folder + ".damaged-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// makeFolder makes a folder with the owner and the mode the journal had.
// Whoever could read the journal has to be able to read what comes after it.
func makeFolder(folder string, rights fs.FileInfo) error {
	if err := os.MkdirAll(folder, folderMode); err != nil {
		return fmt.Errorf("create the journal folder: %w", err)
	}
	if stat, ok := rights.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(folder, int(stat.Uid), int(stat.Gid)); err != nil {
			return fmt.Errorf("give the journal folder to its readers: %w", err)
		}
	}
	// Changing the owner takes away the bit that new files get the folder's
	// group by, so the rights come last.
	if err := os.Chmod(folder, rights.Mode()&(fs.ModePerm|fs.ModeSetgid)); err != nil {
		return fmt.Errorf("give the journal folder to its readers: %w", err)
	}
	return nil
}

// isInPlace reports whether what was written is still where readers look for
// it. With root, a file can be replaced or cut while it is open here, and all
// that is written afterwards would go nowhere.
func (w *Writer) isInPlace() bool {
	there, err := os.Stat(w.segment.Name())
	if err != nil {
		return false
	}
	open, err := w.segment.Stat()
	return err == nil && os.SameFile(there, open) && there.Size() == w.size
}

// putBack restores the newest segment after somebody changed it. What the
// open file still holds is written again if it is whole; otherwise the
// journal goes on from its end.
func (w *Writer) putBack() error {
	name := w.segment.Name()
	moved := besideFolder(w.folder)
	for _, folder := range []string{moved, w.folder} {
		if err := makeFolder(folder, w.rights); err != nil {
			return err
		}
	}
	content := make([]byte, w.size)
	_, unread := w.segment.ReadAt(content, 0)
	if err := os.Rename(name, filepath.Join(moved, filepath.Base(name))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("move the changed entries: %w", err)
	}
	if unread == nil && w.ends(content) {
		if err := os.WriteFile(name+".new", content, fileMode); err != nil {
			return fmt.Errorf("write the entries again: %w", err)
		}
		if err := os.Rename(name+".new", name); err != nil {
			return fmt.Errorf("write the entries again: %w", err)
		}
	} else {
		// Whoever copies it may not have got as far as this.
		name, w.resumes = segmentName(w.head.Seq+1), true
	}
	w.damage = &Damage{Moved: moved, Cause: errors.New("the newest entries were replaced while they were in use")}
	return w.openSegment(filepath.Base(name))
}

// ends reports whether a segment's content leads to the journal's end.
func (w *Writer) ends(content []byte) bool {
	line := content[bytes.LastIndexByte(bytes.TrimSuffix(content, []byte{'\n'}), '\n')+1:]
	signed, err := parseLine(line)
	if err != nil {
		return false
	}
	entry, err := Open(identity.OfPrivate(w.key), signed)
	return err == nil && entry.Seq == w.head.Seq && signed.Hash() == w.head.Hash
}

// TakeDamage returns what happened to the journal since it was opened, once.
func (w *Writer) TakeDamage() *Damage {
	w.mu.Lock()
	defer w.mu.Unlock()
	damage := w.damage
	w.damage = nil
	return damage
}

// recover checks the newest segment and returns the end of the journal.
func (w *Writer) recover() (Head, error) {
	segments, err := listSegments(w.folder)
	if err != nil {
		return Head{}, err
	}
	if len(segments) == 0 {
		return Head{}, nil
	}
	last := segments[len(segments)-1]
	path := filepath.Join(w.folder, last.name)
	content, err := os.ReadFile(path)
	if err != nil {
		return Head{}, fmt.Errorf("read the newest entries: %w", err)
	}

	id := identity.OfPrivate(w.key)
	// The first entry of a segment is checked against the one before it when
	// that segment is still there.
	var head Head
	if last.first > 1 {
		previous, err := endOfSegmentBefore(w.folder, segments, id)
		if err != nil {
			return Head{}, err
		}
		head = previous
	}
	good := 0
	for good < len(content) {
		end := bytes.IndexByte(content[good:], '\n')
		if end < 0 {
			break
		}
		line := content[good : good+end+1]
		signed, err := parseLine(line)
		if err == nil {
			_, head, err = Follow(id, head, signed)
		}
		if err != nil {
			if good+len(line) == len(content) {
				break
			}
			return head, fmt.Errorf("after entry %d: %w", head.Seq, err)
		}
		good += len(line)
	}
	if good < len(content) {
		if err := os.Truncate(path, int64(good)); err != nil {
			return head, fmt.Errorf("remove a half-written entry: %w", err)
		}
	}
	if head.Seq == 0 && last.first > 1 {
		head.Seq = last.first - 1
	}
	return head, nil
}

func endOfSegmentBefore(folder string, segments []segment, id identity.ID) (Head, error) {
	if len(segments) < 2 {
		return Head{}, nil
	}
	content, err := os.ReadFile(filepath.Join(folder, segments[len(segments)-2].name))
	if err != nil {
		return Head{}, fmt.Errorf("read earlier entries: %w", err)
	}
	lines := bytes.Split(bytes.TrimSuffix(content, []byte{'\n'}), []byte{'\n'})
	signed, err := parseLine(lines[len(lines)-1])
	if err != nil {
		return Head{}, fmt.Errorf("read the entry before the newest segment: %w", err)
	}
	entry, err := Open(id, signed)
	if err != nil {
		return Head{}, fmt.Errorf("check the entry before the newest segment: %w", err)
	}
	return Head{Seq: entry.Seq, Hash: signed.Hash()}, nil
}

// Append writes entries and returns once they are on disk.
func (w *Writer) Append(at time.Time, bodies ...json.RawMessage) ([]Signed, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.broken != nil {
		return nil, w.broken
	}
	if len(bodies) == 0 {
		return nil, nil
	}
	if !w.isInPlace() {
		if err := w.putBack(); err != nil {
			return nil, err
		}
	}
	if w.size >= w.limit {
		if err := w.openSegment(segmentName(w.head.Seq + 1)); err != nil {
			return nil, err
		}
	}
	var (
		batch  bytes.Buffer
		signed = make([]Signed, 0, len(bodies))
		head   = w.head
	)
	for _, body := range bodies {
		payload, err := json.Marshal(Entry{Seq: head.Seq + 1, Prev: head.Hash, At: at.UTC(), Body: body, Resumes: w.resumes && len(signed) == 0})
		if err != nil {
			return nil, fmt.Errorf("encode an entry: %w", err)
		}
		if len(payload) > MaxLine {
			return nil, fmt.Errorf("an entry of %d bytes is over the limit of %d", len(payload), MaxLine)
		}
		entry := Signed{Payload: payload, Signature: sign(w.key, entryContext, payload)}
		batch.Write(entry.line())
		signed = append(signed, entry)
		head = Head{Seq: head.Seq + 1, Hash: entry.Hash()}
	}
	if _, err := w.segment.Write(batch.Bytes()); err != nil {
		return nil, w.undo(fmt.Errorf("write to the journal: %w", err))
	}
	if err := w.segment.Sync(); err != nil {
		// After a failed sync the kernel may have dropped the data. Nothing
		// can be said about the file any more until it is read again.
		w.broken = fmt.Errorf("flush the journal: %w", err)
		return nil, w.broken
	}
	w.size += int64(batch.Len())
	w.head, w.resumes = head, false
	return signed, w.publish()
}

// undo removes what a failed write left behind, so that the next one starts
// at a whole line. A full disk is the usual reason.
func (w *Writer) undo(cause error) error {
	if err := w.segment.Truncate(w.size); err != nil {
		w.broken = fmt.Errorf("%w, and cannot be undone: %w", cause, err)
		return w.broken
	}
	return cause
}

// publish tells readers how far they may read. An entry that could still be
// lost must not leave the host: written again after a crash, it would look
// like a rewritten journal.
func (w *Writer) publish() error {
	content, err := json.Marshal(w.head)
	if err != nil {
		return fmt.Errorf("encode the journal's end: %w", err)
	}
	path := filepath.Join(w.folder, headFile)
	temporary := path + ".new"
	if err := os.WriteFile(temporary, content, fileMode); err != nil {
		return fmt.Errorf("publish the journal's end: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("publish the journal's end: %w", err)
	}
	return nil
}

// openSegment starts a segment, or continues it.
func (w *Writer) openSegment(name string) error {
	file, err := os.OpenFile(filepath.Join(w.folder, name), os.O_CREATE|os.O_RDWR|os.O_APPEND, fileMode)
	if err != nil {
		return fmt.Errorf("open a journal segment: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return fmt.Errorf("open a journal segment: %w", err)
	}
	if err := syncFolder(w.folder); err != nil {
		file.Close()
		return fmt.Errorf("record a journal segment: %w", err)
	}
	if w.segment != nil {
		w.segment.Close()
	}
	w.segment, w.size = file, info.Size()
	return nil
}

// Head returns the end of the journal.
func (w *Writer) Head() Head {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.head
}

// Prune removes segments whose entries are all older than before. The segment
// in use always stays.
func (w *Writer) Prune(before time.Time) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	segments, err := listSegments(w.folder)
	if err != nil {
		return 0, err
	}
	removed := 0
	for i := 0; i+1 < len(segments); i++ {
		// The first entry of the next segment is younger than all in this one.
		first, err := firstEntry(filepath.Join(w.folder, segments[i+1].name))
		if err != nil {
			return removed, err
		}
		if first.At.IsZero() || !first.At.Before(before) {
			break
		}
		if err := os.Remove(filepath.Join(w.folder, segments[i].name)); err != nil {
			return removed, fmt.Errorf("remove old entries: %w", err)
		}
		removed++
	}
	return removed, nil
}

func firstEntry(path string) (Entry, error) {
	file, err := os.Open(path)
	if err != nil {
		return Entry{}, fmt.Errorf("read a journal segment: %w", err)
	}
	defer file.Close()
	line, err := bufio.NewReaderSize(file, MaxLine).ReadSlice('\n')
	if errors.Is(err, io.EOF) {
		return Entry{}, nil
	}
	if err != nil {
		return Entry{}, fmt.Errorf("read a journal segment: %w", err)
	}
	signed, err := parseLine(line)
	if err != nil {
		return Entry{}, err
	}
	var entry Entry
	if err := json.Unmarshal(signed.Payload, &entry); err != nil {
		return Entry{}, fmt.Errorf("read a journal segment: %w", err)
	}
	return entry, nil
}

// Close closes the journal.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.broken == nil {
		w.broken = fs.ErrClosed
	}
	return w.segment.Close()
}

type segment struct {
	name  string
	first uint64
}

func segmentName(first uint64) string { return fmt.Sprintf("%020d%s", first, segmentSuffix) }

func listSegments(folder string) ([]segment, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, fmt.Errorf("list the journal: %w", err)
	}
	var segments []segment
	for _, entry := range entries {
		number, ok := strings.CutSuffix(entry.Name(), segmentSuffix)
		if !ok {
			continue
		}
		first, err := strconv.ParseUint(number, 10, 64)
		if err != nil {
			continue
		}
		segments = append(segments, segment{name: entry.Name(), first: first})
	}
	slices.SortFunc(segments, func(a, b segment) int {
		switch {
		case a.first < b.first:
			return -1
		case a.first > b.first:
			return 1
		}
		return 0
	})
	return segments, nil
}

func readHead(folder string) (Head, error) {
	content, err := os.ReadFile(filepath.Join(folder, headFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Head{}, nil
	}
	if err != nil {
		return Head{}, fmt.Errorf("read the journal's end: %w", err)
	}
	var head Head
	if json.Unmarshal(content, &head) != nil {
		// Written without flushing, so a power cut can leave it empty. The
		// entries themselves are the authority.
		return Head{}, nil //nolint:nilerr
	}
	return head, nil
}
