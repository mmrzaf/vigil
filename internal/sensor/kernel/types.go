// Package kernel loads Vigil's kernel programs and talks to them. It is the
// only package that knows the memory layout shared with bpf/vigil.h.
package kernel

import (
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// AuthorKind says who a process acts for.
type AuthorKind uint32

const (
	AuthorNone     AuthorKind = 0
	AuthorSystem   AuthorKind = 1
	AuthorOwner    AuthorKind = 2
	AuthorStranger AuthorKind = 3
	AuthorService  AuthorKind = 4
)

// Author flags.
const (
	AuthorArriving   uint32 = 1 << 0
	AuthorViaRuntime uint32 = 1 << 1
	AuthorVigil      uint32 = 1 << 2
	AuthorFixed      uint32 = 1 << 3
	AuthorEntering   uint32 = 1 << 4
	AuthorArranging  uint32 = 1 << 5
)

// Rule is one kind of refusal.
type Rule uint32

const (
	RuleNone     Rule = 0
	RuleStranger Rule = 1
	RuleShell    Rule = 2
	RuleProgram  Rule = 3
	RuleDoors    Rule = 4
	RuleReach    Rule = 5
	RuleOutbound Rule = 6
	RulePower    Rule = 7
	RuleSelf     Rule = 8
	ruleCount    Rule = 9
)

// Mode is what a rule does when it is broken.
type Mode uint32

const (
	ModeOff        Mode = 0
	ModeRehearsing Mode = 1
	ModeArmed      Mode = 2
)

// Outcome is what happened to an action.
type Outcome uint32

const (
	OutcomeSeen        Outcome = 1
	OutcomeWouldRefuse Outcome = 2
	OutcomeRefused     Outcome = 3
)

// FactKind is the kind of action a fact is about.
type FactKind uint32

const (
	FactDoor      FactKind = 1
	FactProgram   FactKind = 2
	FactReach     FactKind = 3
	FactOutbound  FactKind = 4
	FactPower     FactKind = 5
	FactSignal    FactKind = 6
	FactInspect   FactKind = 7
	FactWrite     FactKind = 8
	FactRead      FactKind = 9
	FactListen    FactKind = 10
	FactNamespace FactKind = 11
)

// What happened to a door.
const (
	DoorOpened  uint32 = 1
	DoorCreated uint32 = 2
	DoorRemoved uint32 = 3
	DoorRenamed uint32 = 4
	DoorMode    uint32 = 5
	DoorOwner   uint32 = 6
	DoorLinked  uint32 = 7
)

// DoorConfig is the class of doors that are recorded and never refused. The
// other classes are the sensor's to number, up to 31.
const DoorConfig uint32 = 1

// DoorSelf is the class of Vigil's own files.
const DoorSelf uint32 = 15

const (
	doorClassBits = 8
	// TreeHidden is added to a tree's class when only hidden entries count.
	TreeHidden uint32 = 1 << 8
	// TreeHostOnly leaves containers alone.
	TreeHostOnly uint32 = 1 << 9
	// TreeArranged lets systemd prepare a unit from inside it.
	TreeArranged uint32 = 1 << 10
)

// OnlyFor adds the number of the one service that may change what is behind a
// door to the door's class: the only one that runs a program, or the one a
// folder belongs to.
func OnlyFor(class, service uint32) uint32 { return class | service<<doorClassBits }

// Why a program start was reported.
const (
	ProgramNew       uint32 = 1 << 0
	ProgramInMemory  uint32 = 1 << 1
	ProgramChanged   uint32 = 1 << 2
	ProgramOnNetwork uint32 = 1 << 3
)

// Service flags.
const (
	ServiceTrusted   uint32 = 1 << 0
	ServiceContainer uint32 = 1 << 1
	ServiceSettling  uint32 = 1 << 2
	ServiceGoesOut   uint32 = 1 << 3
	ServiceRuntime   uint32 = 1 << 4
	ServiceManager   uint32 = 1 << 6
	ServiceConsole   uint32 = 1 << 5
	ServiceGuarded   uint32 = 1 << 7
	ServiceBuilds    uint32 = 1 << 8
)

// Which part of a service's life a program habit belongs to. The bits are
// added to the service's number in a ProgramKey.
const (
	HabitStartup    uint32 = 1 << 30
	HabitViaRuntime uint32 = 1 << 31
)

// Powers beyond the kernel's capability numbers.
const (
	PowerType     uint32 = 59
	PowerMount    uint32 = 60
	PowerSettings uint32 = 61
	PowerRawDisk  uint32 = 62
	PowerGroups   uint32 = 63
)

// Classes of local sockets.
const (
	SocketDocker     uint32 = 1
	SocketContainerd uint32 = 2
	SocketSystemd    uint32 = 3
	SocketBus        uint32 = 4
	SocketVigil      uint32 = 5
	SocketPublic     uint32 = 6
	SocketLogin      uint32 = 7
	SocketNode       uint32 = 8
)

const (
	pathLen    = 256
	keyPathLen = 236
	toolLen    = 16
	programLen = 96
	nameLen    = 64
	argLen     = 64
	args       = 5
	steps      = 6
)

// Author is a process's label.
type Author struct {
	Kind   AuthorKind
	Flags  uint32
	Origin uint64
}

// Service is what the kernel needs to know about a control group.
type Service struct {
	ID      uint32
	Flags   uint32
	Started int64
	Began   uint64
	Powers  uint64
	Reach   uint32
	Doors   uint32
}

// InodeKey names a file independently of its path.
type InodeKey struct {
	Inode  uint64
	Device uint32
	_      uint32
}

// NewInodeKey returns the key for a file, from the numbers stat gives. The
// kernel packs the device's number differently inside.
func NewInodeKey(device, inode uint64) InodeKey {
	return InodeKey{Inode: inode, Device: unix.Major(device)<<20 | unix.Minor(device)}
}

// NameKey names a file by its folder and name.
type NameKey struct {
	Folder InodeKey
	Name   [nameLen]byte
}

// NewNameKey returns the key for a name in a folder. It reports false for a
// name too long to be kept.
func NewNameKey(folder InodeKey, name string) (NameKey, bool) {
	key := NameKey{Folder: folder}
	if len(name) >= nameLen {
		return key, false
	}
	copy(key.Name[:], name)
	return key, true
}

// ProgramKey names a program a service may start.
type ProgramKey struct {
	Service uint32
	Tool    [toolLen]byte
	Path    [keyPathLen]byte
}

// NewProgramKey returns the key for a program: a path, and behind a space the
// tool a program with many of them is asked to be. It reports false for a path
// too long to be a habit.
func NewProgramKey(service uint32, program string) (ProgramKey, bool) {
	key := ProgramKey{Service: service}
	path, tool := program, ""
	if space := strings.LastIndexByte(program, ' '); space > 0 && slices.Contains(manyTools, program[strings.LastIndexByte(program[:space], '/')+1:space]) {
		path, tool = program[:space], program[space+1:]
	}
	if len(path) >= keyPathLen {
		return key, false
	}
	copy(key.Path[:], path)
	copy(key.Tool[:toolLen-1], tool)
	return key, true
}

// manyTools are programs that are many tools in one.
var manyTools = []string{"busybox", "toybox", "coreutils"}

type rawStep struct {
	PID     uint32
	UID     uint32
	Program [programLen]byte
}

type rawFact struct {
	At        uint64
	Author    Author
	Group     uint64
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
	Family    uint16
	Port      uint16
	Steps     uint32
	Address   [16]byte
	Chain     [steps]rawStep
	Path      [pathLen]byte
	Other     [pathLen]byte
	Name      [nameLen]byte
	OtherName [nameLen]byte
	GroupName [nameLen]byte
	Args      [args][argLen]byte
}

type rawAsker struct {
	At      uint64
	Author  Author
	PID     uint32
	Class   uint32
	Changes uint32
	_       uint32
	Chain   [steps]rawStep
}

type relabelling struct {
	From    uint64
	To      Author
	Changed uint64
}

// repeatKey names something an author did, so that it is reported once.
type repeatKey struct {
	Origin uint64
	What   uint64
	Kind   uint32
	Detail uint32
}

type budget struct {
	Since   uint64
	Used    uint64
	Skipped uint64
}
