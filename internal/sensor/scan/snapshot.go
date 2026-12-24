package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mmrzaf/vigil/internal/fact"
)

// File is what is remembered of one door file or folder.
type File struct {
	Class  fact.DoorClass `json:"class"`
	Mode   uint32         `json:"mode"`
	UID    uint32         `json:"uid"`
	GID    uint32         `json:"gid"`
	Device uint64         `json:"device"`
	Inode  uint64         `json:"inode"`
	Size   int64          `json:"size"`
	// Touched is when the inode last changed. Unlike the time of the last
	// write, a program cannot set it.
	Touched int64 `json:"touched"`
	// Digest is the content's digest. It is empty for a folder, and for a
	// settled file in a bulk folder.
	Digest string `json:"digest,omitempty"`
	// Settled is set when the file had not been touched for a while when it
	// was looked at. The clock for Touched moves in steps, so a change right
	// after the look could leave the same time behind.
	Settled bool `json:"settled,omitempty"`
	Bulk    bool `json:"bulk,omitempty"`
	// Entries is set for a folder all of whose entries are doors.
	Entries bool `json:"entries,omitempty"`
}

// IsFolder reports whether it is a folder.
func (f File) IsFolder() bool { return f.Mode&syscall.S_IFMT == syscall.S_IFDIR }

// Setuid reports whether running the file gives the rights of its owner.
func (f File) Setuid() bool {
	return f.Mode&syscall.S_IFMT == syscall.S_IFREG &&
		(f.Mode&syscall.S_ISUID != 0 || (f.Mode&syscall.S_ISGID != 0 && f.Mode&syscall.S_IXGRP != 0))
}

// Snapshot is the state of every door file on a host.
type Snapshot map[string]File

// Keeper keeps the content of doors, so that a change can be described and
// put back.
type Keeper interface {
	Keep(digest string, content []byte) error
}

// maxContent is the largest file whose content is kept.
const maxContent = 1 << 20

// settling is far longer than a step of the file system's clock.
const settling = time.Second

// Take looks at every door. Files that the file system says are unchanged
// since the previous snapshot are not read again.
func (h Host) Take(doors []Door, previous Snapshot, keep Keeper) (Snapshot, error) {
	current := Snapshot{}
	for _, d := range doors {
		err := h.walk(d, func(name string, info fs.FileInfo) error {
			if slices.Contains(ephemeral, name) {
				return nil
			}
			if known, ok := current[name]; ok {
				// An entry of one door can be a door itself, with entries that
				// are guarded as well.
				if name == d.Path && info.IsDir() && (d.Folder || d.Tree) {
					known.Class, known.Entries = d.Class, true
					current[name] = known
				}
				return nil
			}
			file, err := h.look(name, info, d, previous, keep)
			if err != nil || file == nil {
				return err
			}
			current[name] = *file
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return current, nil
}

// Look returns the current state of one path, or nil when nothing is there.
func (h Host) Look(name string, d Door, previous Snapshot, keep Keeper) (*File, error) {
	info, err := os.Lstat(h.at(name))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look at %s: %w", name, err)
	}
	return h.look(name, info, d, previous, keep)
}

func (h Host) look(name string, info fs.FileInfo, d Door, previous Snapshot, keep Keeper) (*File, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("look at %s: the system gives no details", name)
	}
	file := &File{
		Class: d.Class, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid, Device: stat.Dev, Inode: stat.Ino,
		Size: stat.Size, Touched: stat.Ctim.Nano(), Bulk: d.Bulk,
	}
	if info.IsDir() {
		file.Entries = d.Tree || (d.Folder && name == d.Path)
		// A folder's own size and time follow its entries, which are looked
		// at themselves.
		file.Size, file.Touched = 0, 0
		return file, nil
	}
	file.Settled = h.Now().Sub(time.Unix(0, file.Touched)) > settling
	old, known := previous[name]
	unchanged := known && old.sameInode(*file)
	if unchanged && old.Settled {
		file.Digest = old.Digest
		return file, nil
	}
	if d.Bulk && file.Settled && (!unchanged || old.Digest == "") {
		return file, nil
	}
	digest, err := h.digest(name, info, keep)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	file.Digest = digest
	return file, nil
}

func (f File) sameInode(other File) bool {
	return f.Device == other.Device && f.Inode == other.Inode && f.Size == other.Size && f.Touched == other.Touched && f.Mode == other.Mode
}

// digest returns the digest of a file's content and keeps the content when it
// is small. A link's content is where it points.
func (h Host) digest(name string, info fs.FileInfo, keep Keeper) (string, error) {
	var content []byte
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(h.at(name))
		if err != nil {
			return "", err
		}
		content = []byte("link to " + target)
	case !info.Mode().IsRegular():
		content = []byte("special file")
	case info.Size() > maxContent:
		return h.Digest(name)
	default:
		var err error
		if content, err = h.read(name); err != nil {
			return "", err
		}
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	if keep != nil {
		if err := keep.Keep(digest, content); err != nil {
			return "", err
		}
	}
	return digest, nil
}

// Digest returns the digest of a file of any size.
func (h Host) Digest(name string) (string, error) {
	file, err := os.Open(h.at(name))
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// Change is a difference between two looks at a door.
type Change struct {
	Path   string
	Class  fact.DoorClass
	Change fact.Change
	Before *File
	After  *File
}

// Compare returns what changed between two snapshots, in order of path.
func Compare(before, after Snapshot) []Change {
	var changes []Change
	for name, now := range after {
		old, known := before[name]
		switch {
		case !known:
			changes = append(changes, Change{Path: name, Class: now.Class, Change: fact.Added, After: &now})
		case old.differs(now):
			changes = append(changes, Change{Path: name, Class: now.Class, Change: fact.Modified, Before: &old, After: &now})
		}
	}
	for name, old := range before {
		if _, still := after[name]; !still {
			changes = append(changes, Change{Path: name, Class: old.Class, Change: fact.Removed, Before: &old})
		}
	}
	slices.SortFunc(changes, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return changes
}

// differs reports whether a door is not what it was. Being written again with
// the same content is no change.
func (f File) differs(now File) bool {
	if f.Mode != now.Mode || f.UID != now.UID || f.GID != now.GID {
		return true
	}
	if f.Bulk && now.Bulk && !f.sameInode(now) {
		return true
	}
	if f.Bulk && now.Bulk && (f.Digest == "" || now.Digest == "") {
		return false
	}
	return f.Digest != now.Digest
}

// DoorFor returns the door that covers a path, preferring the most specific.
func DoorFor(doors []Door, name string) (Door, bool) {
	var best Door
	found := false
	for _, d := range doors {
		covers := d.Path == name ||
			(d.Tree && strings.HasPrefix(name, d.Path+"/")) ||
			(d.Folder && path.Dir(name) == d.Path)
		if covers && (!found || len(d.Path) > len(best.Path)) {
			best, found = d, true
		}
	}
	if slices.Contains(ephemeral, name) || (best.Unwatched && best.Path != name) {
		return Door{}, false
	}
	return best, found
}
