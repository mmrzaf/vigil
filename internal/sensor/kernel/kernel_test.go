package kernel

import (
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// The Go types are written by hand. These tests hold them to the C ones.

func TestTypesHaveTheLayoutOfTheKernelPrograms(t *testing.T) {
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"author":      Author{},
		"service":     Service{},
		"inode_key":   InodeKey{},
		"name_key":    NameKey{},
		"program_key": ProgramKey{},
		"step":        rawStep{},
		"fact":        rawFact{},
		"asker":       rawAsker{},
		"budget":      budget{},
		"repeat_key":  repeatKey{},
		"relabelling": relabelling{},
	} {
		var layout *btf.Struct
		if err := spec.Types.TypeByName(name, &layout); err != nil {
			t.Errorf("struct %s: %v", name, err)
			continue
		}
		if got, want := binary.Size(value), int(layout.Size); got != want {
			t.Errorf("struct %s has %d bytes in Go and %d in C", name, got, want)
		}
	}
}

func TestConstantsMatchTheHeader(t *testing.T) {
	header, err := os.ReadFile("../../../bpf/vigil.h")
	if err != nil {
		t.Fatal(err)
	}
	defined := map[string]uint32{}
	pattern := regexp.MustCompile(`(?m)^\s*(?:#define\s+)?([A-Z][A-Z_0-9]+)\s*=?\s+\(?(\d+)U?(?:\s*<<\s*(\d+))?\)?,?$`)
	for _, match := range pattern.FindAllStringSubmatch(string(header), -1) {
		value, err := strconv.ParseUint(match[2], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		if match[3] != "" {
			shift, err := strconv.ParseUint(match[3], 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			value <<= shift
		}
		defined[match[1]] = uint32(value)
	}
	mirrored := map[string]uint32{
		"AUTHOR_NONE": uint32(AuthorNone), "AUTHOR_SYSTEM": uint32(AuthorSystem),
		"AUTHOR_OWNER": uint32(AuthorOwner), "AUTHOR_STRANGER": uint32(AuthorStranger),
		"AUTHOR_SERVICE":  uint32(AuthorService),
		"AUTHOR_ARRIVING": AuthorArriving, "AUTHOR_VIA_RUNTIME": AuthorViaRuntime, "AUTHOR_VIGIL": AuthorVigil,
		"AUTHOR_FIXED": AuthorFixed, "AUTHOR_ENTERING": AuthorEntering, "AUTHOR_ARRANGING": AuthorArranging,
		"RULE_NONE": uint32(RuleNone), "RULE_STRANGER": uint32(RuleStranger), "RULE_SHELL": uint32(RuleShell),
		"RULE_PROGRAM": uint32(RuleProgram), "RULE_DOORS": uint32(RuleDoors), "RULE_REACH": uint32(RuleReach),
		"RULE_OUTBOUND": uint32(RuleOutbound), "RULE_POWER": uint32(RulePower), "RULE_SELF": uint32(RuleSelf),
		"RULE_COUNT": uint32(ruleCount),
		"MODE_OFF":   uint32(ModeOff), "MODE_REHEARSING": uint32(ModeRehearsing), "MODE_ARMED": uint32(ModeArmed),
		"OUTCOME_SEEN": uint32(OutcomeSeen), "OUTCOME_WOULD_REFUSE": uint32(OutcomeWouldRefuse),
		"OUTCOME_REFUSED": uint32(OutcomeRefused),
		"FACT_DOOR":       uint32(FactDoor), "FACT_PROGRAM": uint32(FactProgram), "FACT_REACH": uint32(FactReach),
		"FACT_OUTBOUND": uint32(FactOutbound), "FACT_POWER": uint32(FactPower), "FACT_SIGNAL": uint32(FactSignal),
		"FACT_INSPECT": uint32(FactInspect), "FACT_WRITE": uint32(FactWrite), "FACT_READ": uint32(FactRead),
		"FACT_LISTEN": uint32(FactListen), "FACT_NAMESPACE": uint32(FactNamespace),
		"DOOR_CONFIG": DoorConfig, "DOOR_SELF": DoorSelf, "DOOR_OPENED": DoorOpened, "DOOR_CREATED": DoorCreated, "DOOR_REMOVED": DoorRemoved,
		"DOOR_RENAMED": DoorRenamed, "DOOR_MODE": DoorMode, "DOOR_OWNER": DoorOwner, "DOOR_LINKED": DoorLinked,
		"PROGRAM_NEW": ProgramNew, "PROGRAM_IN_MEMORY": ProgramInMemory, "PROGRAM_CHANGED": ProgramChanged,
		"PROGRAM_ON_NETWORK": ProgramOnNetwork,
		"SERVICE_TRUSTED":    ServiceTrusted, "SERVICE_CONTAINER": ServiceContainer, "SERVICE_SETTLING": ServiceSettling,
		"SERVICE_GOES_OUT": ServiceGoesOut, "SERVICE_RUNTIME": ServiceRuntime, "SERVICE_CONSOLE": ServiceConsole, "SERVICE_MANAGER": ServiceManager, "SERVICE_GUARDED": ServiceGuarded, "SERVICE_BUILDS": ServiceBuilds,
		"HABIT_STARTUP": HabitStartup, "HABIT_VIA_RUNTIME": HabitViaRuntime,
		"POWER_TYPE": PowerType, "POWER_MOUNT": PowerMount, "POWER_SETTINGS": PowerSettings, "POWER_RAW_DISK": PowerRawDisk, "POWER_GROUPS": PowerGroups,
		"SOCKET_DOCKER": SocketDocker, "SOCKET_CONTAINERD": SocketContainerd, "SOCKET_SYSTEMD": SocketSystemd,
		"SOCKET_BUS": SocketBus, "SOCKET_VIGIL": SocketVigil, "SOCKET_PUBLIC": SocketPublic, "SOCKET_LOGIN": SocketLogin, "SOCKET_NODE": SocketNode, "DOOR_CLASS_BITS": doorClassBits, "TREE_HIDDEN": TreeHidden, "TREE_HOST_ONLY": TreeHostOnly, "TREE_ARRANGED": TreeArranged,
		"PATH_LEN": pathLen, "KEY_PATH_LEN": keyPathLen, "TOOL_LEN": toolLen, "PROGRAM_LEN": programLen, "NAME_LEN": nameLen,
		"ARG_LEN": argLen, "ARGS": args, "STEPS": steps,
	}
	for name, value := range defined {
		got, ok := mirrored[name]
		if !ok {
			t.Errorf("%s is in vigil.h and not in Go", name)
		} else if got != value {
			t.Errorf("%s is %d in vigil.h and %d in Go", name, value, got)
		}
	}
	for name := range mirrored {
		if _, ok := defined[name]; !ok {
			t.Errorf("%s is in Go and not in vigil.h", name)
		}
	}
}

// Every field the programs read must exist in a real kernel. Loading them
// needs root; resolving the fields does not.
func TestEveryKernelFieldExists(t *testing.T) {
	kernel := runningKernel(t)
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	for name, program := range spec.Programs {
		var relocations []*btf.CORERelocation
		for i := range program.Instructions {
			if relocation := btf.CORERelocationMetadata(&program.Instructions[i]); relocation != nil {
				relocations = append(relocations, relocation)
			}
		}
		fixups, err := btf.CORERelocate(relocations, []*btf.Spec{kernel}, binary.LittleEndian,
			func(btf.Type) (btf.TypeID, error) { return 1, nil })
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for i, fixup := range fixups {
			if strings.Contains(fixup.String(), "poison") {
				t.Errorf("%s: %v is not in this kernel", name, relocations[i])
			}
		}
	}
}

func TestAttachTargetsExist(t *testing.T) {
	kernel := runningKernel(t)
	spec, err := loadSpec()
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Programs) < 20 {
		t.Fatalf("only %d programs in the object", len(spec.Programs))
	}
	for name, program := range spec.Programs {
		target := program.AttachTo
		switch {
		case strings.HasPrefix(program.SectionName, "lsm/"):
			target = "bpf_lsm_" + target
		case strings.HasPrefix(program.SectionName, "iter/"):
			target = "bpf_iter_" + target
		case strings.HasPrefix(program.SectionName, "tp_btf/"):
			var event *btf.Typedef
			if err := kernel.TypeByName("btf_trace_"+target, &event); err != nil {
				t.Errorf("%s attaches to a tracepoint this kernel lacks: %s", name, target)
			}
			continue
		}
		var function *btf.Func
		if err := kernel.TypeByName(target, &function); err != nil {
			t.Errorf("%s attaches to a function this kernel lacks: %s", name, target)
		}
	}
}

func TestDecodesAFact(t *testing.T) {
	raw := rawFact{
		At: 5e9, Author: Author{Kind: AuthorService, Origin: 77}, Kind: FactOutbound,
		Rule: RuleOutbound, Outcome: OutcomeRefused, Family: 2, Port: 443,
		Address: [16]byte{203, 0, 113, 9}, Steps: 2,
	}
	copy(raw.Chain[0].Program[:], "/usr/bin/curl")
	copy(raw.Chain[1].Program[:], "/usr/local/bin/shop")
	copy(raw.Args[0][:], "curl")
	sample := make([]byte, binary.Size(raw))
	if _, err := binary.Encode(sample, binary.LittleEndian, raw); err != nil {
		t.Fatal(err)
	}
	fact, err := decodeFact(sample)
	if err != nil {
		t.Fatal(err)
	}
	if fact.Address.String() != "203.0.113.9:443" {
		t.Errorf("address is %s", fact.Address)
	}
	if len(fact.Steps) != 2 || fact.Steps[1].Program != "/usr/local/bin/shop" {
		t.Errorf("steps are %+v", fact.Steps)
	}
	if len(fact.Args) != 1 || fact.Args[0] != "curl" {
		t.Errorf("args are %q", fact.Args)
	}
}

func TestTheToolsOfAProgramAreToldApart(t *testing.T) {
	shell, _ := NewProgramKey(1, "/bin/busybox sh")
	clock, _ := NewProgramKey(1, "/bin/busybox date")
	if shell == clock || text(shell.Path[:]) != "/bin/busybox" || text(shell.Tool[:]) != "sh" {
		t.Errorf("keys are %q %q and %q", text(shell.Path[:]), text(shell.Tool[:]), text(clock.Tool[:]))
	}
	spaced, _ := NewProgramKey(1, "/srv/my app/run it")
	if text(spaced.Path[:]) != "/srv/my app/run it" || spaced.Tool != [toolLen]byte{} {
		t.Errorf("a path with spaces became %q, %q", text(spaced.Path[:]), text(spaced.Tool[:]))
	}
}

func TestRefusesAShortFact(t *testing.T) {
	if _, err := decodeFact(make([]byte, 100)); err == nil {
		t.Fatal("a truncated fact was accepted")
	}
}

func TestStepCountCannotExceedTheChain(t *testing.T) {
	if got := decodeSteps(make([]rawStep, steps), 1000); len(got) != steps {
		t.Fatalf("decoded %d steps", len(got))
	}
}

// runningKernel returns the types of this machine's kernel, if it is one that
// Vigil runs on.
func runningKernel(t *testing.T) *btf.Spec {
	t.Helper()
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		t.Fatal(err)
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(name.Release[:]), "%d.%d", &major, &minor); err != nil {
		t.Fatal(err)
	}
	if major < 6 || major == 6 && minor < 12 {
		t.Skipf("Vigil needs kernel 6.12, and this is %d.%d", major, minor)
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("this kernel has no type information: %v", err)
	}
	return spec
}
