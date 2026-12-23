package kernel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

// Step is one process on the way from an action back to its beginning.
type Step struct {
	PID     uint32
	UID     uint32
	Program string
}

// Fact is one report from the kernel.
type Fact struct {
	// At is the time since boot.
	At     time.Duration
	Author Author
	Group  uint64
	// GroupName is the last part of the control group's path.
	GroupName string
	Kind      FactKind
	Rule      Rule
	Outcome   Outcome
	Class     uint32
	Detail    uint32
	Service   uint32
	PID       uint32
	UID       uint32
	LoginUID  uint32
	Session   uint32
	Inode     InodeKey
	Address   netip.AddrPort
	Steps     []Step
	// Path is the file or folder acted on, and Name the entry in it, when the
	// action was about a name in a folder. Other and OtherName are where it
	// went.
	Path, Name, Other, OtherName string
	Args                         []string
}

// Asker is who last asked a runtime to change something.
type Asker struct {
	At      time.Duration
	Author  Author
	PID     uint32
	Class   uint32
	Changes uint32
	Steps   []Step
}

func decodeFact(sample []byte) (Fact, error) {
	var raw rawFact
	if len(sample) < binary.Size(raw) {
		return Fact{}, fmt.Errorf("kernel fact has %d bytes, want %d", len(sample), binary.Size(raw))
	}
	if _, err := binary.Decode(sample, binary.LittleEndian, &raw); err != nil {
		return Fact{}, fmt.Errorf("decode kernel fact: %w", err)
	}
	fact := Fact{
		At:        time.Duration(raw.At),
		Author:    raw.Author,
		Group:     raw.Group,
		GroupName: text(raw.GroupName[:]),
		Kind:      raw.Kind,
		Rule:      raw.Rule,
		Outcome:   raw.Outcome,
		Class:     raw.Class,
		Detail:    raw.Detail,
		Service:   raw.Service,
		PID:       raw.PID,
		UID:       raw.UID,
		LoginUID:  raw.LoginUID,
		Session:   raw.Session,
		Inode:     raw.Inode,
		Address:   decodeAddress(raw.Family, raw.Address, raw.Port),
		Steps:     decodeSteps(raw.Chain[:], raw.Steps),
		Path:      text(raw.Path[:]),
		Name:      text(raw.Name[:]),
		Other:     text(raw.Other[:]),
		OtherName: text(raw.OtherName[:]),
	}
	for i := range raw.Args {
		if raw.Args[i][0] == 0 {
			break
		}
		fact.Args = append(fact.Args, text(raw.Args[i][:]))
	}
	return fact, nil
}

func decodeSteps(chain []rawStep, count uint32) []Step {
	count = min(count, uint32(len(chain)))
	decoded := make([]Step, 0, count)
	for _, step := range chain[:count] {
		decoded = append(decoded, Step{PID: step.PID, UID: step.UID, Program: text(step.Program[:])})
	}
	return decoded
}

func decodeAddress(family uint16, address [16]byte, port uint16) netip.AddrPort {
	const ipv4, ipv6 = 2, 10
	switch family {
	case ipv4:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(address[:4])), port)
	case ipv6:
		return netip.AddrPortFrom(netip.AddrFrom16(address).Unmap(), port)
	default:
		return netip.AddrPort{}
	}
}

// text returns the bytes up to the first zero.
func text(raw []byte) string {
	if end := bytes.IndexByte(raw, 0); end >= 0 {
		raw = raw[:end]
	}
	return string(raw)
}
