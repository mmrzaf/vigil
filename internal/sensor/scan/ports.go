package scan

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mmrzaf/vigil/internal/fact"
)

// Port is an open port and who holds it.
type Port struct {
	Protocol string
	Address  netip.Addr
	Port     uint16
	// PID and Program are of one of the processes that hold it, or zero when
	// it belongs to none, as with the kernel's own sockets.
	PID     int
	Program string
	inode   uint64
}

// Public reports whether the port can be reached from outside the host.
func (p Port) Public() bool { return !p.Address.Unmap().IsLoopback() }

// Key names the port regardless of who holds it.
func (p Port) Key() string {
	return p.Protocol + " " + netip.AddrPortFrom(p.Address.Unmap(), p.Port).String()
}

const (
	tcpListening = "0A"
	udpOpen      = "07"
)

// Ports returns the host's open ports. UDP ports in the range the kernel
// hands out by itself belong to programs waiting for an answer and are left
// out.
func (h Host) Ports() ([]Port, error) {
	low, high := h.temporaryPorts()
	var ports []Port
	for _, source := range []struct{ file, protocol, state string }{
		{"/proc/net/tcp", "tcp", tcpListening}, {"/proc/net/tcp6", "tcp", tcpListening},
		{"/proc/net/udp", "udp", udpOpen}, {"/proc/net/udp6", "udp", udpOpen},
	} {
		content, err := h.read(source.file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read the open ports: %w", err)
		}
		found, err := parsePorts(content, source.protocol, source.state)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", source.file, err)
		}
		for _, p := range found {
			if p.Protocol == "udp" && p.Port >= low && p.Port <= high {
				continue
			}
			ports = append(ports, p)
		}
	}
	if err := h.findHolders(ports); err != nil {
		return nil, err
	}
	slices.SortFunc(ports, func(a, b Port) int { return strings.Compare(a.Key(), b.Key()) })
	return slices.CompactFunc(ports, func(a, b Port) bool { return a.Key() == b.Key() }), nil
}

func (h Host) temporaryPorts() (low, high uint16) {
	low, high = 32768, 60999
	content, err := h.read("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return low, high
	}
	fields := strings.Fields(string(content))
	if len(fields) != 2 {
		return low, high
	}
	from, errFrom := strconv.ParseUint(fields[0], 10, 16)
	to, errTo := strconv.ParseUint(fields[1], 10, 16)
	if errFrom != nil || errTo != nil {
		return low, high
	}
	return uint16(from), uint16(to)
}

func parsePorts(content []byte, protocol, state string) ([]Port, error) {
	var ports []Port
	first := true
	for line := range strings.Lines(string(content)) {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != state {
			continue
		}
		address, err := parseHexAddress(fields[1])
		if err != nil {
			return nil, err
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("read a socket's number: %w", err)
		}
		ports = append(ports, Port{Protocol: protocol, Address: address.Addr(), Port: address.Port(), inode: inode})
	}
	return ports, nil
}

// parseHexAddress reads the kernel's form: words of four bytes in the
// machine's order, then the port.
func parseHexAddress(text string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(text, ":")
	raw, err := hex.DecodeString(host)
	if !ok || err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("%q is not an address", text)
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	number, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not a port", port)
	}
	address, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(address, uint16(number)), nil
}

func (h Host) findHolders(ports []Port) error {
	wanted := map[string][]int{}
	for i, p := range ports {
		name := "socket:[" + strconv.FormatUint(p.inode, 10) + "]"
		wanted[name] = append(wanted[name], i)
	}
	processes, err := os.ReadDir(h.at("/proc"))
	if err != nil {
		return fmt.Errorf("list the processes: %w", err)
	}
	for _, process := range processes {
		pid, err := strconv.Atoi(process.Name())
		if err != nil {
			continue
		}
		folder := h.at("/proc/" + process.Name())
		handles, err := os.ReadDir(filepath.Join(folder, "fd"))
		if err != nil {
			// It ended, or it is not ours to look into.
			continue
		}
		for _, handle := range handles {
			target, err := os.Readlink(filepath.Join(folder, "fd", handle.Name()))
			if err != nil {
				continue
			}
			for _, i := range wanted[target] {
				if ports[i].PID == 0 {
					ports[i].PID = pid
					ports[i].Program, _ = os.Readlink(filepath.Join(folder, "exe"))
				}
			}
		}
	}
	return nil
}

// skipped folders hold other systems' files: those of containers.
var skipped = []string{"/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers"}

// Setuid returns every file on the host's own disks that runs with the
// rights of its owner. It looks at every folder, so it is not for often.
func (h Host) Setuid() (Snapshot, error) {
	found := Snapshot{}
	root := h.at("/")
	err := filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := "/" + strings.TrimPrefix(strings.TrimPrefix(full, root), "/")
		if entry.IsDir() {
			if slices.Contains(skipped, name) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) == 0 {
			return nil
		}
		file, err := h.look(name, info, Door{Class: fact.Setuid, Bulk: true}, nil, nil)
		if err != nil {
			return err
		}
		if file != nil && file.Setuid() {
			found[name] = *file
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look for setuid files: %w", err)
	}
	return found, nil
}
