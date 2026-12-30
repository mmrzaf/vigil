// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
//
// Values and layouts shared by the kernel programs and the sensor.
// internal/sensor/kernel mirrors them, and a test there compares the two.
#ifndef VIGIL_H
#define VIGIL_H

#define PATH_LEN 256
#define KEY_PATH_LEN 236
#define TOOL_LEN 16
#define PROGRAM_LEN 96
#define NAME_LEN 64
#define ARG_LEN 64
#define ARGS 5
#define STEPS 6

// The class of doors that are recorded and never refused. The other classes
// belong to the sensor.
#define DOOR_CONFIG 1
// Vigil's own files. They are protected from reads as well as changes.
#define DOOR_SELF 15

enum author_kind {
	AUTHOR_NONE = 0,
	AUTHOR_SYSTEM = 1,
	AUTHOR_OWNER = 2,
	AUTHOR_STRANGER = 3,
	AUTHOR_SERVICE = 4,
};

enum author_flags {
	// The login has not started its first program yet. sshd is still doing
	// its own work for it.
	AUTHOR_ARRIVING = 1 << 0,
	// The process entered the container through the runtime.
	AUTHOR_VIA_RUNTIME = 1 << 1,
	// The process belongs to Vigil.
	AUTHOR_VIGIL = 1 << 2,
	// The author is a robot's login: a service that does not follow its
	// control group.
	AUTHOR_FIXED = 1 << 3,
	// The process is still the runtime's, on its way into a container.
	AUTHOR_ENTERING = 1 << 4,
	// systemd itself made this process, and it still prepares the unit from
	// inside it. Ends at the unit's own program.
	AUTHOR_ARRANGING = 1 << 5,
};

enum rule {
	RULE_NONE = 0,
	RULE_STRANGER = 1,
	RULE_SHELL = 2,
	RULE_PROGRAM = 3,
	RULE_DOORS = 4,
	RULE_REACH = 5,
	RULE_OUTBOUND = 6,
	RULE_POWER = 7,
	RULE_SELF = 8,
	RULE_COUNT = 9,
};

enum mode {
	MODE_OFF = 0,
	MODE_REHEARSING = 1,
	MODE_ARMED = 2,
};

enum outcome {
	OUTCOME_SEEN = 1,
	OUTCOME_WOULD_REFUSE = 2,
	OUTCOME_REFUSED = 3,
};

enum fact_kind {
	FACT_DOOR = 1,
	FACT_PROGRAM = 2,
	FACT_REACH = 3,
	FACT_OUTBOUND = 4,
	FACT_POWER = 5,
	FACT_SIGNAL = 6,
	FACT_INSPECT = 7,
	FACT_WRITE = 8,
	FACT_READ = 9,
	FACT_LISTEN = 10,
	FACT_NAMESPACE = 11,
};

enum door_op {
	DOOR_OPENED = 1,
	DOOR_CREATED = 2,
	DOOR_REMOVED = 3,
	DOOR_RENAMED = 4,
	DOOR_MODE = 5,
	DOOR_OWNER = 6,
	DOOR_LINKED = 7,
};

// Why a program start was reported.
enum program_reason {
	PROGRAM_NEW = 1 << 0,
	PROGRAM_IN_MEMORY = 1 << 1,
	PROGRAM_CHANGED = 1 << 2,
	PROGRAM_ON_NETWORK = 1 << 3,
};

enum service_flags {
	// The owner's or the system's own machinery: no rule applies.
	SERVICE_TRUSTED = 1 << 0,
	SERVICE_CONTAINER = 1 << 1,
	// A deploy just happened: violations are learned instead of refused.
	SERVICE_SETTLING = 1 << 2,
	// Talking to the internet is a habit.
	SERVICE_GOES_OUT = 1 << 3,
	// Moves processes between control groups as its job.
	SERVICE_RUNTIME = 1 << 4,
	// The provider's console: its processes act for the owner.
	SERVICE_CONSOLE = 1 << 5,
	// The systemd of one account, which starts units as the first one does.
	SERVICE_MANAGER = 1 << 6,
	// Vigil's node: no other service may signal it or look into it.
	SERVICE_GUARDED = 1 << 7,
	// An image being built: it runs what it has just fetched or made.
	SERVICE_BUILDS = 1 << 8,
};

// Powers beyond the capability numbers, kept in the same bit set.
#define POWER_TYPE 59
#define POWER_MOUNT 60
#define POWER_SETTINGS 61
#define POWER_RAW_DISK 62
#define POWER_GROUPS 63

enum socket_class {
	SOCKET_DOCKER = 1,
	SOCKET_CONTAINERD = 2,
	SOCKET_SYSTEMD = 3,
	SOCKET_BUS = 4,
	SOCKET_VIGIL = 5,
	// Harmless to reach: name service, logging.
	SOCKET_PUBLIC = 6,
	// Of a program the owner runs in a session: a terminal multiplexer, an
	// agent that holds keys.
	SOCKET_LOGIN = 7,
	// Of the node, which a link may talk to and nothing else.
	SOCKET_NODE = 8,
};

// A door's value holds its class, and above it the number of the only service
// that runs the program behind it. That one may change it: it gains nothing.
#define DOOR_CLASS_BITS 8
#define DOOR_CLASS_MASK 0xff

// A tree's value holds a class, or nothing for a part of one that is free.
// Only hidden entries may count, and containers may be left alone: their files
// are kept on the host, and so are written there in their name.
#define TREE_HIDDEN (1U << 8)
#define TREE_HOST_ONLY (1U << 9)
// systemd arranges a unit's view here from inside the unit, before the unit's
// own program starts.
#define TREE_ARRANGED (1U << 10)

struct author {
	__u32 kind;
	__u32 flags;
	__u64 origin;
};

struct service {
	__u32 id;
	__u32 flags;
	// When it started: in seconds since 1970, to compare with file times,
	// and in nanoseconds since boot, to tell startup from normal running.
	__s64 started;
	__u64 began;
	__u64 powers;
	__u32 reach;
	__u32 doors;
};

struct inode_key {
	__u64 inode;
	__u32 device;
	__u32 pad;
};

// A file known by its folder and name, so that it stays a door when it is
// replaced by another file, and before it exists.
struct name_key {
	struct inode_key folder;
	char name[NAME_LEN];
};

// What a service does while starting, and what the runtime runs inside it on
// request, are habits of their own. A startup script must not make a shell
// normal for the days that follow.
#define HABIT_STARTUP (1U << 30)
#define HABIT_VIA_RUNTIME (1U << 31)

struct program_key {
	__u32 service;
	// Which of its tools a program with many is asked to be: busybox is a
	// shell or a clock, depending on the name it is called by.
	char tool[TOOL_LEN];
	char path[KEY_PATH_LEN];
};

struct step {
	__u32 pid;
	__u32 uid;
	char program[PROGRAM_LEN];
};

struct fact {
	__u64 at;
	struct author author;
	__u64 group;
	__u32 kind;
	__u32 rule;
	__u32 outcome;
	__u32 class;
	__u32 detail;
	__u32 service;
	__u32 pid;
	__u32 uid;
	__u32 login_uid;
	__u32 session;
	struct inode_key inode;
	__u16 family;
	__u16 port;
	__u32 steps;
	__u8 address[16];
	struct step chain[STEPS];
	char path[PATH_LEN];
	char other[PATH_LEN];
	char name[NAME_LEN];
	char other_name[NAME_LEN];
	// The control group's name, which outlives the group in this report.
	char group_name[NAME_LEN];
	char args[ARGS][ARG_LEN];
};

struct asker {
	__u64 at;
	struct author author;
	__u32 pid;
	__u32 class;
	__u32 changes;
	__u32 pad;
	struct step chain[STEPS];
};

// A change of author for everything that runs for an origin.
struct relabelling {
	__u64 from;
	struct author to;
	// How many tasks the last pass changed.
	__u64 changed;
};

// How much one author has reported lately, and how much was left out.
struct budget {
	__u64 since;
	__u64 used;
	__u64 skipped;
};

#endif
