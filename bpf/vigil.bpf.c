// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
//
// Vigil's kernel part: who is acting, what they may do, and what to report.
// docs/kernel.md is the description of its behavior.
#include "kernel.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "vigil.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define EPERM 1
#define EAGAIN 11

#define SECOND 1000000000ULL
#define RELEASE_AFTER (60 * SECOND)
#define STARTUP (60 * SECOND)
#define REPEAT_WINDOW (10 * SECOND)
#define BUDGET_WINDOW (10 * SECOND)
#define BUDGET 256

#define PF_KTHREAD 0x00200000
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2

#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define S_IFCHR 0020000
#define S_IFDIR 0040000
#define S_ISUID 0004000
#define S_ISGID 0002000
#define S_IXGRP 0000010
#define S_IROTH 0000004

#define TMPFS_MAGIC 0x01021994
#define RAMFS_MAGIC 0x858458f6
#define CGROUP2_MAGIC 0x63677270
#define PROC_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define DEBUGFS_MAGIC 0x64626720
#define TRACEFS_MAGIC 0x74726163
#define SECURITYFS_MAGIC 0x73636673
#define CONFIGFS_MAGIC 0x62656570
#define EFIVARFS_MAGIC 0xde5e81e4
#define BINFMTFS_MAGIC 0x42494e4d
#define ANON_INODE_MAGIC 0x09041934
#define PID_FS_MAGIC 0x50494446

#define MINORBITS 20
#define PTS_MAJOR 136
#define PTS_MAJORS 8

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10

#define CAP_SETFCAP 31
#define CAP_NET_ADMIN 12
#define CAP_SYS_MODULE 16
#define CAP_SYS_RAWIO 17
#define CAP_SYS_PTRACE 19
#define CAP_SYS_ADMIN 21
#define CAP_SYS_BOOT 22
#define CAP_SYS_TIME 25
#define CAP_MAC_OVERRIDE 32
#define CAP_MAC_ADMIN 33
#define CAP_PERFMON 38
#define CAP_BPF 39
#define CAP_OPT_NOAUDIT 2

#define PTRACE_MODE_ATTACH 0x2

#define TEMP_DEPTH 24

extern int bpf_path_d_path(struct path *path, char *buf, __u64 buf__sz) __ksym;

// ---------------------------------------------------------------------------
// State

struct task_state {
	struct author author;
	__u64 args;
	char program[PROGRAM_LEN];
	char text[PATH_LEN];
	char word[ARG_LEN];
	__u32 last;
	struct program_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_state);
} tasks SEC(".maps");

// Logins by the control group of their session, for tasks that have no label.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct author);
} logins SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct service);
} services SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct program_key);
	__type(value, __u32);
} programs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct inode_key);
	__type(value, __u32);
} doors SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct name_key);
	__type(value, __u32);
} named_doors SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u32);
} sockets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u32);
} temporary SEC(".maps");

// Folders that no service has any business in, however deep. They hold what
// the system and the owner run without looking.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct inode_key);
	__type(value, __u32);
} trees SEC(".maps");

// Folders with doors somewhere below them. Moving one away takes the doors
// with it, and leaves room for others under the same names.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct inode_key);
	__type(value, __u32);
} above SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, char[16]);
	__type(value, __u32);
} shells SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, char[16]);
	__type(value, __u32);
} many_tools SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, RULE_COUNT);
	__type(key, __u32);
	__type(value, __u32);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} beat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

// Control groups a process has already been moved into.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} entered SEC(".maps");

// Services that opened a port. Before that nobody can get at them from
// outside, so that is where their startup ends.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} serving SEC(".maps");

// Who recently asked a runtime for something, so that a change the runtime
// makes can be traced to the one who asked.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct asker);
} askers SEC(".maps");

struct connection {
	__u32 class;
	__u32 pad;
	// The stranger that made this listening socket.
	__u64 made_by;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct connection);
} connections SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct relabelling);
} relabel SEC(".maps");

struct repeat_key {
	__u64 origin;
	__u64 what;
	__u32 kind;
	__u32 detail;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct repeat_key);
	__type(value, __u64);
} repeats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct budget);
} budgets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} facts SEC(".maps");

// ---------------------------------------------------------------------------
// Authors

static __always_inline __u64 group_of(struct task_struct *task)
{
	return BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
}

static __always_inline void author_of_group(__u64 group, struct author *author)
{
	struct author *login = bpf_map_lookup_elem(&logins, &group);

	if (login) {
		*author = *login;
		return;
	}
	author->kind = AUTHOR_SERVICE;
	author->flags = 0;
	author->origin = group;
}

static __always_inline struct task_state *state_of_current(void)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return bpf_task_storage_get(&tasks, task, 0, 0);
}

static __always_inline void current_author(struct author *author)
{
	struct task_state *state = state_of_current();

	if (state && state->author.kind) {
		*author = state->author;
		return;
	}
	author_of_group(bpf_get_current_cgroup_id(), author);
}

static __always_inline struct service *service_of(const struct author *author)
{
	__u64 group = author->origin;

	if (author->kind != AUTHOR_SERVICE)
		return NULL;
	return bpf_map_lookup_elem(&services, &group);
}

// Whether a rule about services applies to this author at all.
static __always_inline bool is_restricted_service(const struct author *author,
						  const struct service *service)
{
	if (author->kind != AUTHOR_SERVICE)
		return false;
	return !service || !(service->flags & (SERVICE_TRUSTED | SERVICE_CONSOLE));
}

// Whether a unit or container is still being prepared from inside its control
// group, by systemd or a runtime. What they do then is not the service's.
static __always_inline bool is_prepared(const struct author *author)
{
	return author->flags & (AUTHOR_ENTERING | AUTHOR_ARRANGING);
}

// A stranger is restricted from its first program on. Until then sshd, as
// root, is still setting the session up.
static __always_inline bool is_restricted_stranger(const struct author *author)
{
	if (author->kind != AUTHOR_STRANGER)
		return false;
	if (!(author->flags & AUTHOR_ARRIVING))
		return true;
	return (__u32)bpf_get_current_uid_gid() != 0;
}

// ---------------------------------------------------------------------------
// Decisions

static __always_inline bool sensor_alive(void)
{
	__u32 zero = 0;
	__u64 *at = bpf_map_lookup_elem(&beat, &zero);
	__u64 now = bpf_ktime_get_ns();

	return at && *at && now - *at < RELEASE_AFTER;
}

// What happens to an action that breaks a rule, whoever did it.
static __always_inline __u32 decide(__u32 rule)
{
	__u32 *mode = bpf_map_lookup_elem(&rules, &rule);

	if (!mode || *mode == MODE_OFF)
		return 0;
	if (*mode == MODE_ARMED && sensor_alive())
		return OUTCOME_REFUSED;
	return OUTCOME_WOULD_REFUSE;
}

// What happens to an action that is not a habit of the service. A control
// group the sensor has not looked at yet is only reported: a trusted process
// made it a moment ago. After a deploy, the ordinary kind of news is learned
// instead of refused; what gives power over the host never is.
static __always_inline __u32 decide_habit(__u32 rule, const struct service *service,
					  bool ordinary)
{
	__u32 outcome = decide(rule);

	if (outcome && (!service || (ordinary && (service->flags & SERVICE_SETTLING))))
		return OUTCOME_SEEN;
	return outcome;
}

static __always_inline int answer(__u32 outcome)
{
	return outcome == OUTCOME_REFUSED ? -EPERM : 0;
}

// ---------------------------------------------------------------------------
// Reporting

static __always_inline void count_dropped(void)
{
	__u32 zero = 0;
	__u64 *count = bpf_map_lookup_elem(&dropped, &zero);

	if (count)
		__sync_fetch_and_add(count, 1);
}

// The same thing by the same author is reported once per window, and one
// author cannot use up the buffer.
static __always_inline bool worth_reporting(const struct author *author, __u32 kind,
					    __u32 detail, __u64 what)
{
	struct repeat_key key = {
		.origin = author->origin,
		.what = what,
		.kind = kind,
		.detail = detail,
	};
	__u64 now = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&repeats, &key);
	struct budget *budget;

	if (last && now - *last < REPEAT_WINDOW)
		return false;
	bpf_map_update_elem(&repeats, &key, &now, BPF_ANY);

	budget = bpf_map_lookup_elem(&budgets, &key.origin);
	if (!budget) {
		struct budget fresh = {.since = now, .used = 1};

		bpf_map_update_elem(&budgets, &key.origin, &fresh, BPF_ANY);
		return true;
	}
	if (now - budget->since > BUDGET_WINDOW) {
		budget->since = now;
		budget->used = 0;
	}
	if (__sync_fetch_and_add(&budget->used, 1) >= BUDGET) {
		// The sensor reads this and looks at the doors itself.
		__sync_fetch_and_add(&budget->skipped, 1);
		return false;
	}
	return true;
}

static __noinline __u32 trace_steps(struct step *chain)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 count = 0;
	int i;

	for (i = 0; i < STEPS; i++) {
		struct task_state *state;
		struct step *step = &chain[i];

		if (!task || task->pid == 0)
			break;
		step->pid = task->tgid;
		step->uid = BPF_CORE_READ(task, cred, uid.val);
		state = bpf_task_storage_get(&tasks, task, 0, 0);
		if (state && state->program[0])
			bpf_probe_read_kernel(step->program, sizeof(step->program),
					      state->program);
		else
			bpf_probe_read_kernel_str(step->program, sizeof(step->program),
						  task->comm);
		count++;
		if (task->tgid == 1)
			break;
		task = task->real_parent;
	}
	return count;
}

static const struct fact empty_fact;

static __noinline struct fact *start_fact(const struct author *author, __u32 kind)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct fact *fact;

	if (!author)
		return NULL;
	fact = bpf_ringbuf_reserve(&facts, sizeof(*fact), 0);
	if (!fact) {
		count_dropped();
		return NULL;
	}
	// Too large for the compiler's own way of clearing memory.
	bpf_probe_read_kernel(fact, sizeof(*fact), &empty_fact);
	fact->at = bpf_ktime_get_boot_ns();
	fact->author = *author;
	fact->group = bpf_get_current_cgroup_id();
	fact->kind = kind;
	fact->pid = task->tgid;
	fact->uid = (__u32)bpf_get_current_uid_gid();
	fact->login_uid = BPF_CORE_READ(task, loginuid.val);
	fact->session = task->sessionid;
	bpf_probe_read_kernel_str(fact->group_name, sizeof(fact->group_name),
				  BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, name));
	return fact;
}

static __always_inline struct inode_key key_of(struct inode *inode)
{
	struct inode_key key = {};

	key.inode = BPF_CORE_READ(inode, i_ino);
	key.device = BPF_CORE_READ(inode, i_sb, s_dev);
	return key;
}

static __always_inline __u64 mix(__u64 a, __u64 b)
{
	a ^= b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2);
	return a;
}

static __always_inline __u64 mix_name(__u64 a, struct dentry *dentry)
{
	__u64 words[4] = {};

	bpf_probe_read_kernel_str(words, sizeof(words), BPF_CORE_READ(dentry, d_name.name));
	return mix(mix(mix(mix(a, words[0]), words[1]), words[2]), words[3]);
}

// ---------------------------------------------------------------------------
// Inheritance

SEC("lsm/task_alloc")
int BPF_PROG(on_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	struct task_state *parent = state_of_current();
	struct task_state *child;

	if (ret || !parent || !parent->author.kind)
		return ret;
	child = bpf_task_storage_get(&tasks, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!child)
		// A stranger's child must not run without its label.
		return parent->author.kind == AUTHOR_STRANGER ? -EAGAIN : 0;
	child->author = parent->author;
	bpf_probe_read_kernel(child->program, sizeof(child->program), parent->program);
	return 0;
}

static __always_inline void enter_group(struct task_struct *task, __u64 group, bool moved)
{
	struct task_state *state = bpf_task_storage_get(&tasks, task, 0,
							BPF_LOCAL_STORAGE_GET_F_CREATE);
	struct service *mover;
	__u32 arranging;
	__u8 one = 1;

	if (!state)
		return;
	// Logins keep their author wherever they go.
	if (state->author.kind == AUTHOR_OWNER || state->author.kind == AUTHOR_STRANGER)
		return;
	if (state->author.flags & (AUTHOR_VIGIL | AUTHOR_FIXED))
		return;
	if (state->author.kind == AUTHOR_SERVICE && state->author.origin == group)
		return;
	mover = service_of(&state->author);
	if (mover && (mover->flags & SERVICE_MANAGER))
		moved = false;
	arranging = state->author.flags & AUTHOR_ARRANGING;
	author_of_group(group, &state->author);
	state->author.flags |= arranging;
	if (!moved)
		return;
	state->author.flags |= AUTHOR_ENTERING;
	if (bpf_map_lookup_elem(&entered, &group))
		state->author.flags |= AUTHOR_VIA_RUNTIME;
	else
		bpf_map_update_elem(&entered, &group, &one, BPF_ANY);
}

// systemd starts a unit's process directly inside the unit's control group,
// and a runtime can do the same with a container's.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	struct task_state *made = bpf_task_storage_get(&tasks, parent, 0, 0);
	struct service *manager = made ? service_of(&made->author) : NULL;
	__u64 group = group_of(child);

	if (group != group_of(parent))
		enter_group(child, group, parent->tgid != 1);
	// Only what systemd forks itself. A process that was orphaned is its
	// child as well, and was not made by it.
	if (parent->tgid == 1 || (manager && (manager->flags & SERVICE_MANAGER))) {
		struct task_state *state = bpf_task_storage_get(&tasks, child, 0, 0);

		if (state)
			state->author.flags |= AUTHOR_ARRANGING;
	}
	return 0;
}

SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(on_group_change, struct cgroup *group, const char *path,
	     struct task_struct *task, bool threadgroup)
{
	enter_group(task, BPF_CORE_READ(group, kn, id), true);
	return 0;
}

// Label everything that was running before the programs were loaded.
SEC("iter/task")
int label_running(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	struct task_state *state;

	if (!task)
		return 0;
	state = bpf_task_storage_get(&tasks, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!state || state->author.kind)
		return 0;
	if (task->tgid == 1 || (task->flags & PF_KTHREAD)) {
		state->author.kind = AUTHOR_SYSTEM;
		return 0;
	}
	author_of_group(group_of(task), &state->author);
	return 0;
}

// Give everything that runs for one origin another author. The sensor repeats
// this until a pass finds nothing, because tasks may be made while it runs.
SEC("iter/task")
int relabel_origin(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	struct relabelling *order;
	struct task_state *state;
	__u32 zero = 0;

	order = bpf_map_lookup_elem(&relabel, &zero);
	if (!task || !order || !order->from)
		return 0;
	state = bpf_task_storage_get(&tasks, task, 0, 0);
	if (!state || state->author.origin != order->from ||
	    (state->author.kind == order->to.kind && state->author.origin == order->to.origin))
		return 0;
	state->author = order->to;
	__sync_fetch_and_add(&order->changed, 1);
	return 0;
}

// ---------------------------------------------------------------------------
// Programs

static const char executor[] = "/usr/lib/systemd/systemd-executor";

static __always_inline int remember_args(__u64 args)
{
	struct task_state *state = state_of_current();

	if (state)
		state->args = args;
	return 0;
}

SEC("fentry/__x64_sys_execve")
int BPF_PROG(on_execve, const struct pt_regs *regs)
{
	return remember_args(BPF_CORE_READ(regs, si));
}

SEC("fentry/__x64_sys_execveat")
int BPF_PROG(on_execveat, const struct pt_regs *regs)
{
	return remember_args(BPF_CORE_READ(regs, dx));
}

static __noinline int copy_args(struct fact *fact, __u64 args)
{
	int i;

	if (!fact)
		return 0;
	for (i = 0; i < ARGS; i++) {
		__u64 arg = 0;

		if (bpf_probe_read_user(&arg, sizeof(arg), (void *)(args + i * sizeof(arg))) || !arg)
			break;
		bpf_probe_read_user_str(fact->args[i], ARG_LEN, (void *)arg);
	}
	return 0;
}

// Whether a program is many tools in one.
static __always_inline bool has_many_tools(const char name[16])
{
	return bpf_map_lookup_elem(&many_tools, name);
}

static long find_slash(__u32 i, void *context)
{
	struct task_state *state = *(struct task_state **)context;
	char c;

	if (i >= ARG_LEN)
		return 1;
	c = state->word[i];
	if (!c)
		return 1;
	if (c == '/')
		state->last = i + 1;
	return 0;
}

// The last part of the path or bare name in state->word.
static __always_inline void last_part(struct task_state *state, char *tool)
{
	state->last = 0;
	bpf_loop(ARG_LEN, find_slash, &state, 0);
	bpf_probe_read_kernel_str(tool, TOOL_LEN, state->word + (state->last & (ARG_LEN - 1)));
}

// What a program was called by its caller.
static __always_inline void read_tool(struct task_state *state, char *tool, __u32 index)
{
	__u64 arg = 0;

	__builtin_memset(tool, 0, TOOL_LEN);
	if (bpf_probe_read_user(&arg, sizeof(arg), (void *)(state->args + (__u64)index * sizeof(arg))) || !arg)
		return;
	if (bpf_probe_read_user_str(state->word, sizeof(state->word), (void *)arg) <= 0)
		return;
	last_part(state, tool);
}

// What the first line of a script calls its interpreter.
static __always_inline void read_interpreter(struct task_state *state, char *tool, const char *interp)
{
	__builtin_memset(tool, 0, TOOL_LEN);
	if (bpf_probe_read_kernel_str(state->word, sizeof(state->word), interp) <= 0)
		return;
	last_part(state, tool);
}

// Whether a standard stream of the current task is an internet socket.
static __always_inline bool is_on_network(struct files_struct *files, int number)
{
	struct fdtable *table = BPF_CORE_READ(files, fdt);
	struct file **slots = BPF_CORE_READ(table, fd);
	struct file *file = NULL;
	struct socket *socket;
	__u16 family;

	if (bpf_probe_read_kernel(&file, sizeof(file), slots + number) || !file)
		return false;
	if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
		return false;
	socket = BPF_CORE_READ(file, private_data);
	family = BPF_CORE_READ(socket, sk, __sk_common.skc_family);
	return family == AF_INET || family == AF_INET6;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(on_program, struct linux_binprm *bprm, int ret)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_state *state;
	struct service *service = NULL;
	struct author author;
	struct inode *inode;
	struct fact *fact;
	const char *filename, *interp;
	const unsigned char *base;
	char name[16] = {}, tool[TOOL_LEN] = {};
	__u32 *habit, reasons = 0, rule = RULE_PROGRAM, outcome, allowed = 0;
	__u64 magic, group;
	umode_t mode;
	int length;

	if (ret)
		return ret;
	state = bpf_task_storage_get(&tasks, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!state)
		return 0;

	group = bpf_get_current_cgroup_id();
	if (!state->author.kind)
		author_of_group(group, &state->author);
	// A service is the control group it runs in, whoever started it there.
	if (state->author.kind == AUTHOR_SERVICE && state->author.origin != group &&
	    !(state->author.flags & AUTHOR_FIXED)) {
		__u32 arranging = state->author.flags & AUTHOR_ARRANGING;

		author_of_group(group, &state->author);
		state->author.flags |= arranging;
	}
	author = state->author;

	length = bpf_path_d_path(&bprm->file->f_path, state->text, sizeof(state->text));
	if (length < 0)
		bpf_probe_read_kernel_str(state->text, sizeof(state->text), bprm->filename);

	// For a script the kernel asks twice: for the script and for its
	// interpreter. The script is the more telling name.
	filename = bprm->filename;
	interp = bprm->interp;
	if (filename == interp)
		bpf_probe_read_kernel_str(state->program, sizeof(state->program), state->text);

	if ((author.flags & AUTHOR_ARRANGING) && bpf_strncmp(state->text, sizeof(executor), executor)) {
		state->author.flags &= ~AUTHOR_ARRANGING;
		author.flags &= ~AUTHOR_ARRANGING;
	}

	inode = bprm->file->f_inode;
	mode = BPF_CORE_READ(inode, i_mode);
	base = BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name);
	bpf_probe_read_kernel_str(name, sizeof(name), base);

	if (author.kind == AUTHOR_STRANGER) {
		bool gains = ((mode & S_ISUID) && BPF_CORE_READ(inode, i_uid.val) == 0) ||
			     ((mode & S_ISGID) && (mode & S_IXGRP));

		state->author.flags &= ~AUTHOR_ARRIVING;
		outcome = gains ? decide(RULE_STRANGER) : OUTCOME_SEEN;
		fact = start_fact(&author, FACT_PROGRAM);
		if (fact) {
			fact->rule = gains ? RULE_STRANGER : RULE_NONE;
			fact->outcome = outcome;
			bpf_probe_read_kernel_str(fact->path, sizeof(fact->path), state->text);
			copy_args(fact, state->args);
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
		return answer(outcome);
	}
	if (author.kind == AUTHOR_OWNER) {
		state->author.flags &= ~AUTHOR_ARRIVING;
		return 0;
	}
	service = service_of(&author);
	// What a robot's login starts is the robot's, and no longer sshd's.
	state->author.flags &= ~AUTHOR_ARRIVING;
	if (!is_restricted_service(&author, service))
		return 0;
	magic = BPF_CORE_READ(inode, i_sb, s_magic);
	if (author.flags & AUTHOR_ENTERING) {
		// The runtime runs a copy of itself from memory inside the control
		// group, before anything of the container's. Only a runtime can
		// have put a process there.
		if (magic == TMPFS_MAGIC)
			return 0;
		state->author.flags &= ~AUTHOR_ENTERING;
	}

	__builtin_memset(&state->key, 0, sizeof(state->key));
	if (has_many_tools(name)) {
		if (filename != interp) {
			read_interpreter(state, tool, interp);
		} else {
			read_tool(state, tool, 0);
			if (has_many_tools(tool))
				read_tool(state, tool, 1);
		}
		__builtin_memcpy(state->key.tool, tool, sizeof(tool));
		__builtin_memcpy(name, tool, sizeof(name));
	}
	state->key.service = service ? service->id : 0;
	if (author.flags & AUTHOR_VIA_RUNTIME)
		state->key.service |= HABIT_VIA_RUNTIME;
	else if (!bpf_map_lookup_elem(&serving, &group) &&
		 (!service || bpf_ktime_get_boot_ns() - service->began < STARTUP))
		// A control group the sensor has not seen yet was just made.
		state->key.service |= HABIT_STARTUP;
	bpf_probe_read_kernel_str(state->key.path, sizeof(state->key.path), state->text);
	habit = bpf_map_lookup_elem(&programs, &state->key);
	if (!habit) {
		// Some programs are part of how every service starts.
		__u32 number = state->key.service;

		state->key.service = 0;
		habit = bpf_map_lookup_elem(&programs, &state->key);
		state->key.service = number;
	}
	if (habit)
		allowed = *habit;
	else
		reasons |= PROGRAM_NEW;

	if (magic == TMPFS_MAGIC || magic == RAMFS_MAGIC)
		reasons |= PROGRAM_IN_MEMORY;
	if (service && (service->flags & SERVICE_CONTAINER) && service->started &&
	    BPF_CORE_READ(inode, i_ctime_sec) > service->started)
		reasons |= PROGRAM_CHANGED;
	if (is_on_network(task->files, 0) || is_on_network(task->files, 1)) {
		reasons |= PROGRAM_ON_NETWORK;
		// Servers hand a connection to a program of their own, as sshd
		// does. A shell on a connection is something else.
		if (bpf_map_lookup_elem(&shells, name))
			rule = RULE_SHELL;
	}

	// Every program of a build is new. A shell that somebody is wired to is no
	// part of one.
	if (rule != RULE_SHELL &&
	    (!(reasons & ~allowed) || (service && (service->flags & SERVICE_BUILDS))))
		return 0;
	// What the runtime puts into a container on request was asked for by
	// whoever may talk to the runtime. The sensor reports it with its asker.
	if (rule == RULE_SHELL)
		outcome = decide(rule);
	else if (author.flags & AUTHOR_VIA_RUNTIME)
		outcome = OUTCOME_SEEN;
	else
		// A new version explains new programs. It does not explain one that
		// is not part of it.
		outcome = decide_habit(rule, service, !(reasons & ~PROGRAM_NEW));
	if (!outcome)
		return 0;

	if (worth_reporting(&author, FACT_PROGRAM, reasons,
			    mix(mix(key_of(inode).inode, key_of(inode).device), *(__u64 *)tool))) {
		fact = start_fact(&author, FACT_PROGRAM);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->detail = reasons;
			fact->service = state->key.service;
			__builtin_memcpy(fact->name, state->key.tool, TOOL_LEN);
			fact->inode = key_of(inode);
			bpf_probe_read_kernel_str(fact->path, sizeof(fact->path), state->text);
			copy_args(fact, state->args);
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

// ---------------------------------------------------------------------------
// Files

static __always_inline bool in_temporary(struct dentry *dentry)
{
	int i;

	for (i = 0; i < TEMP_DEPTH; i++) {
		struct inode *inode = BPF_CORE_READ(dentry, d_inode);
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);

		if (inode) {
			struct inode_key key = key_of(inode);

			if (bpf_map_lookup_elem(&temporary, &key))
				return true;
		}
		if (!parent || parent == dentry)
			return false;
		dentry = parent;
	}
	return false;
}

// Whether a file is under /proc/sys, in whichever mount of /proc.
static __always_inline bool in_proc_sys(struct dentry *dentry)
{
	struct dentry *below = NULL;
	char name[4] = {};
	int i;

	for (i = 0; i < TEMP_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);

		if (!parent || parent == dentry)
			break;
		below = dentry;
		dentry = parent;
	}
	if (!below)
		return false;
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(below, d_name.name));
	return name[0] == 's' && name[1] == 'y' && name[2] == 's';
}

// The class of a door known by itself: by its name in its folder, or by its
// inode, which also finds it through another link.
static __always_inline __u32 class_for(__u32 value, const struct service *service)
{
	__u32 only = value >> DOOR_CLASS_BITS;

	if (only && service && service->id == only)
		return 0;
	return value & DOOR_CLASS_MASK;
}

static __always_inline __u32 class_of_file(struct dentry *dentry, struct inode *folder,
					   const struct service *service)
{
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	struct name_key name = {};
	struct inode_key key;
	__u32 *class;

	if (folder) {
		name.folder = key_of(folder);
		bpf_probe_read_kernel_str(name.name, sizeof(name.name),
					  BPF_CORE_READ(dentry, d_name.name));
		class = bpf_map_lookup_elem(&named_doors, &name);
		if (class)
			return class_for(*class, service);
	}
	if (inode) {
		key = key_of(inode);
		class = bpf_map_lookup_elem(&doors, &key);
		if (class)
			return class_for(*class, service);
	}
	return 0;
}

// The class of a folder all of whose entries are doors.
static __always_inline __u32 class_of_folder(struct inode *folder, const struct service *service)
{
	struct inode_key key;
	__u32 *class;

	if (!folder)
		return 0;
	key = key_of(folder);
	class = bpf_map_lookup_elem(&doors, &key);
	return class ? class_for(*class, service) : 0;
}

static __always_inline __u32 door_class(struct dentry *dentry, struct inode *folder,
					const struct service *service)
{
	__u32 class = class_of_file(dentry, folder, service);

	return class ? class : class_of_folder(folder, service);
}

// Whether an entry of a home folder is hidden, which is where programs keep
// what they do on their own. Caches are only read as data.
static __always_inline bool is_hidden(struct dentry *dentry)
{
	char name[8] = {};

	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(dentry, d_name.name));
	if (name[0] != '.')
		return false;
	return !(name[1] == 'c' && name[2] == 'a' && name[3] == 'c' && name[4] == 'h' &&
		 name[5] == 'e' && !name[6]);
}

// Whether systemd is still preparing a unit from inside it. It is known by who
// made the process. Anybody can start the same program.
static __always_inline bool is_arranging(void)
{
	struct task_state *state = state_of_current();

	return state && (state->author.flags & AUTHOR_ARRANGING);
}

// The class of the guarded tree that something lies in. Asked only about what
// services change, because it walks all the way up.
static __always_inline __u32 class_of_tree(struct dentry *dentry, const struct service *service)
{
	struct dentry *below = NULL;
	int i;

	for (i = 0; i < TEMP_DEPTH; i++) {
		struct inode *inode = BPF_CORE_READ(dentry, d_inode);
		struct dentry *parent = BPF_CORE_READ(dentry, d_parent);

		if (inode) {
			struct inode_key key = key_of(inode);
			__u32 *tree = bpf_map_lookup_elem(&trees, &key);

			if (tree) {
				if ((*tree & TREE_HIDDEN) && !(below && is_hidden(below)))
					return 0;
				if ((*tree & TREE_HOST_ONLY) && service &&
				    (service->flags & SERVICE_CONTAINER))
					return 0;
				if ((*tree & TREE_ARRANGED) && is_arranging())
					return 0;
				return *tree & DOOR_CLASS_MASK;
			}
		}
		if (!parent || parent == dentry)
			return 0;
		below = dentry;
		dentry = parent;
	}
	return 0;
}

static __always_inline __u32 decide_door(const struct author *author,
					 const struct service *service, __u32 class,
					 __u32 *rule)
{
	*rule = RULE_NONE;
	if (!is_restricted_service(author, service))
		return OUTCOME_SEEN;
	// A control group nobody has looked at yet belongs to a unit or a
	// container that a trusted process just created.
	if (!service || class == DOOR_CONFIG || (service->doors & (1U << (class & 31))))
		return OUTCOME_SEEN;
	*rule = RULE_DOORS;
	return decide_habit(RULE_DOORS, service, false);
}

// The class of the doors below a folder that is about to be moved or replaced.
static __always_inline __u32 class_above(struct dentry *dentry)
{
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	struct inode_key key;
	__u32 *class;

	if (!inode || (BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFDIR)
		return 0;
	key = key_of(inode);
	class = bpf_map_lookup_elem(&above, &key);
	return class ? *class : 0;
}

// A change to a name in a folder.
static __always_inline int change_name(__u32 op, const struct path *folder,
				       struct dentry *dentry, const struct path *to,
				       struct dentry *to_dentry)
{
	struct inode *dir = BPF_CORE_READ(folder, dentry, d_inode);
	struct inode *to_dir = to ? BPF_CORE_READ(to, dentry, d_inode) : NULL;
	struct author author;
	struct service *service;
	struct fact *fact;
	__u32 class, outcome, rule = RULE_NONE, kind = FACT_DOOR;

	current_author(&author);
	// The sensor knows what it does itself.
	if (author.flags & AUTHOR_VIGIL)
		return 0;
	service = service_of(&author);
	// What replaces a file matters more than the folder it happens in.
	class = to ? class_of_file(to_dentry, to_dir, service) : 0;
	if (!class)
		class = class_of_file(dentry, dir, service);
	if (!class && to)
		class = class_of_folder(to_dir, service);
	if (!class)
		class = class_of_folder(dir, service);

	if (is_restricted_stranger(&author)) {
		if (!class && in_temporary(BPF_CORE_READ(folder, dentry)) &&
		    (!to || in_temporary(BPF_CORE_READ(to, dentry))))
			return 0;
		rule = RULE_STRANGER;
		outcome = decide(RULE_STRANGER);
		if (!class)
			kind = FACT_WRITE;
	} else {
		if (op == DOOR_RENAMED && (!class || class == DOOR_CONFIG)) {
			__u32 below = class_above(dentry);

			if (!below && to)
				below = class_above(to_dentry);
			if (below)
				class = below;
		}
		if (!class && is_restricted_service(&author, service)) {
			class = to ? class_of_tree(to_dentry, service) : 0;
			if (!class)
				class = class_of_tree(dentry, service);
		}
		// A file made with the setuid bit from the start, on the host.
		if (!class && (op != DOOR_MODE || (service && (service->flags & SERVICE_CONTAINER))))
			return 0;
		outcome = decide_door(&author, service, class, &rule);
	}
	if (!outcome)
		return 0;
	if (worth_reporting(&author, kind, op,
			    mix_name(key_of(dir).inode, dentry))) {
		fact = start_fact(&author, kind);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->class = class;
			fact->detail = op;
			fact->inode = key_of(dir);
			bpf_path_d_path((struct path *)folder, fact->path, sizeof(fact->path));
			bpf_probe_read_kernel_str(fact->name, sizeof(fact->name),
						  BPF_CORE_READ(dentry, d_name.name));
			if (to) {
				bpf_path_d_path((struct path *)to, fact->other,
						sizeof(fact->other));
				bpf_probe_read_kernel_str(fact->other_name,
							  sizeof(fact->other_name),
							  BPF_CORE_READ(to_dentry, d_name.name));
			}
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

static __always_inline bool runs_as_owner(umode_t mode)
{
	return (mode & S_ISUID) || ((mode & S_ISGID) && (mode & S_IXGRP));
}

SEC("lsm/path_mknod")
int BPF_PROG(on_mknod, const struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev, int ret)
{
	__u32 type = mode & S_IFMT;

	if (ret)
		return ret;
	return change_name((!type || type == S_IFREG) && runs_as_owner(mode) ? DOOR_MODE :
									       DOOR_CREATED,
			   dir, dentry, NULL, NULL);
}

SEC("lsm/path_mkdir")
int BPF_PROG(on_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode, int ret)
{
	return ret ? ret : change_name(DOOR_CREATED, dir, dentry, NULL, NULL);
}

SEC("lsm/path_symlink")
int BPF_PROG(on_symlink, const struct path *dir, struct dentry *dentry, const char *old_name,
	     int ret)
{
	return ret ? ret : change_name(DOOR_CREATED, dir, dentry, NULL, NULL);
}

// A second name for a door is a way to change it from elsewhere.
static __always_inline int link_door(struct dentry *old_dentry, const struct path *new_dir,
				     struct dentry *new_dentry, bool *handled)
{
	struct author author;
	struct service *service;
	struct fact *fact;
	struct inode *inode;
	__u32 class, outcome, rule, kind = FACT_DOOR;

	*handled = false;
	current_author(&author);
	service = service_of(&author);
	if (is_restricted_stranger(&author)) {
		// A stranger may link within the temporary folders, and nowhere
		// else: a second name in /tmp is a way around every check.
		class = door_class(old_dentry, BPF_CORE_READ(old_dentry, d_parent, d_inode), NULL);
		if (!class)
			class = class_of_tree(old_dentry, NULL);
		if (!class && in_temporary(old_dentry) &&
		    in_temporary(BPF_CORE_READ(new_dir, dentry)))
			return 0;
		rule = RULE_STRANGER;
		outcome = decide(rule);
		if (!outcome)
			return 0;
		if (!class)
			kind = FACT_WRITE;
		*handled = true;
	} else {
		if (!is_restricted_service(&author, service))
			return 0;
		class = door_class(old_dentry, BPF_CORE_READ(old_dentry, d_parent, d_inode), service);
		if (!class)
			class = class_of_tree(old_dentry, service);
		if (!class)
			return 0;
		outcome = decide_door(&author, service, class, &rule);
		if (outcome != OUTCOME_REFUSED && outcome != OUTCOME_WOULD_REFUSE)
			return 0;
		*handled = true;
	}
	inode = BPF_CORE_READ(old_dentry, d_inode);
	if (worth_reporting(&author, kind, DOOR_LINKED, mix(key_of(inode).inode, key_of(inode).device))) {
		fact = start_fact(&author, kind);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->class = class;
			fact->detail = DOOR_LINKED;
			fact->inode = key_of(BPF_CORE_READ(new_dir, dentry, d_inode));
			bpf_path_d_path((struct path *)new_dir, fact->path, sizeof(fact->path));
			bpf_probe_read_kernel_str(fact->name, sizeof(fact->name),
						  BPF_CORE_READ(new_dentry, d_name.name));
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/path_link")
int BPF_PROG(on_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry, int ret)
{
	bool handled;

	if (ret)
		return ret;
	ret = link_door(old_dentry, new_dir, new_dentry, &handled);
	if (handled)
		return ret;
	return change_name(DOOR_LINKED, new_dir, new_dentry, NULL, NULL);
}

SEC("lsm/path_unlink")
int BPF_PROG(on_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : change_name(DOOR_REMOVED, dir, dentry, NULL, NULL);
}

SEC("lsm/path_rmdir")
int BPF_PROG(on_rmdir, const struct path *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : change_name(DOOR_REMOVED, dir, dentry, NULL, NULL);
}

SEC("lsm/path_rename")
int BPF_PROG(on_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret)
{
	return ret ? ret : change_name(DOOR_RENAMED, old_dir, old_dentry, new_dir, new_dentry);
}

// A change to an existing file: its mode, its owner or its length.
static __always_inline int change_file(__u32 op, const struct path *path, bool gives_power)
{
	struct dentry *dentry = BPF_CORE_READ(path, dentry);
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);
	struct author author;
	struct service *service;
	struct fact *fact;
	__u32 class, outcome, rule = RULE_NONE, kind = FACT_DOOR;

	current_author(&author);
	if (author.flags & AUTHOR_VIGIL)
		return 0;
	service = service_of(&author);
	class = door_class(dentry, BPF_CORE_READ(dentry, d_parent, d_inode), service);
	if (!class && is_restricted_service(&author, service))
		class = class_of_tree(dentry, service);

	if (is_restricted_stranger(&author)) {
		if (in_temporary(dentry) && !gives_power)
			return 0;
		rule = RULE_STRANGER;
		outcome = decide(RULE_STRANGER);
		if (!class)
			kind = FACT_WRITE;
	} else {
		if (!class && !gives_power)
			return 0;
		// Images are built out of setuid files; inside a container they
		// give nothing on the host.
		if (!class && service && (service->flags & SERVICE_CONTAINER))
			return 0;
		outcome = decide_door(&author, service, class, &rule);
	}
	if (!outcome)
		return 0;
	if (worth_reporting(&author, kind, op, mix(key_of(inode).inode, key_of(inode).device))) {
		fact = start_fact(&author, kind);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->class = class;
			fact->detail = op;
			fact->inode = key_of(inode);
			bpf_path_d_path((struct path *)path, fact->path, sizeof(fact->path));
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/path_chmod")
int BPF_PROG(on_chmod, const struct path *path, umode_t mode, int ret)
{
	umode_t before;
	bool gives_power;

	if (ret)
		return ret;
	before = BPF_CORE_READ(path, dentry, d_inode, i_mode);
	gives_power = (before & S_IFMT) == S_IFREG && runs_as_owner(mode);
	return change_file(DOOR_MODE, path, gives_power);
}

SEC("lsm/path_chown")
int BPF_PROG(on_chown, const struct path *path, __u64 uid, __u64 gid, int ret)
{
	return ret ? ret : change_file(DOOR_OWNER, path, false);
}

SEC("lsm/path_truncate")
int BPF_PROG(on_truncate, const struct path *path, int ret)
{
	return ret ? ret : change_file(DOOR_OPENED, path, false);
}

static __always_inline int report_open(struct file *file, const struct author *author,
				       __u32 kind, __u32 rule, __u32 outcome, __u32 class,
				       __u32 detail)
{
	struct inode *inode = file->f_inode;
	struct fact *fact;

	if (!worth_reporting(author, kind, detail,
			     mix(key_of(inode).inode, key_of(inode).device)))
		return answer(outcome);
	fact = start_fact(author, kind);
	if (fact) {
		fact->rule = rule;
		fact->outcome = outcome;
		fact->class = class;
		fact->detail = detail;
		fact->inode = key_of(inode);
		bpf_path_d_path(&file->f_path, fact->path, sizeof(fact->path));
		fact->steps = trace_steps(fact->chain);
		bpf_ringbuf_submit(fact, 0);
	}
	return answer(outcome);
}

static __always_inline int open_as_stranger(struct file *file, const struct author *author,
					    umode_t mode, bool writes, __u32 class)
{
	struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	__u32 type = mode & S_IFMT;
	__u32 outcome;
	__u64 magic;

	if (type == S_IFBLK) {
		outcome = decide(RULE_STRANGER);
		return outcome ? report_open(file, author, FACT_POWER, RULE_STRANGER, outcome, 0,
					     POWER_RAW_DISK) : 0;
	}
	if (type == S_IFCHR) {
		// Another session's terminal shows its owner's keystrokes.
		dev_t device = BPF_CORE_READ(file, f_inode, i_rdev);
		__u32 major = device >> MINORBITS;
		struct task_struct *task = bpf_get_current_task_btf();

		if (major < PTS_MAJOR || major >= PTS_MAJOR + PTS_MAJORS ||
		    (author->flags & AUTHOR_ARRIVING) ||
		    (device & ((1U << MINORBITS) - 1)) ==
			    (__u32)BPF_CORE_READ(task, signal, tty, index))
			return 0;
		outcome = decide(RULE_STRANGER);
		return outcome ? report_open(file, author, FACT_READ, RULE_STRANGER, outcome, 0, 0) : 0;
	}
	if (type != S_IFREG)
		return 0;
	// Handles to things that are not files.
	magic = BPF_CORE_READ(file, f_inode, i_sb, s_magic);
	if (magic == ANON_INODE_MAGIC || magic == PID_FS_MAGIC)
		return 0;
	if (!class && in_temporary(dentry))
		return 0;
	if (writes) {
		outcome = decide(RULE_STRANGER);
		return outcome ? report_open(file, author, class ? FACT_DOOR : FACT_WRITE,
					     RULE_STRANGER, outcome, class, DOOR_OPENED) : 0;
	}
	// A stranger may read what everyone may read.
	if (mode & S_IROTH)
		return 0;
	outcome = decide(RULE_STRANGER);
	return outcome ? report_open(file, author, FACT_READ, RULE_STRANGER, outcome, class, 0) : 0;
}

SEC("lsm/file_open")
int BPF_PROG(on_open, struct file *file, int ret)
{
	struct author author;
	struct service *service;
	struct inode *inode;
	struct dentry *dentry;
	__u32 class = 0, rule = RULE_NONE, outcome;
	umode_t mode;
	bool writes;

	if (ret)
		return ret;
	writes = file->f_mode & FMODE_WRITE;
	current_author(&author);
	if (author.flags & AUTHOR_VIGIL)
		return 0;

	inode = file->f_inode;
	mode = BPF_CORE_READ(inode, i_mode);
	dentry = BPF_CORE_READ(file, f_path.dentry);
	service = service_of(&author);

	if (!writes && author.kind != AUTHOR_STRANGER) {
		// Vigil's own files are not for services to read. The node reads
		// what it keeps, and the owner and the system read everything.
		if (author.kind == AUTHOR_SERVICE && is_restricted_service(&author, service) &&
		    !(service && (service->flags & SERVICE_GUARDED)) &&
		    !(mode & S_IROTH) &&
		    ((mode & S_IFMT) == S_IFREG || (mode & S_IFMT) == S_IFDIR)) {
			class = door_class(dentry, BPF_CORE_READ(dentry, d_parent, d_inode), service);
			if (class == DOOR_SELF) {
				rule = RULE_SELF;
				outcome = decide_habit(rule, service, false);
				if (!outcome)
					return 0;
				return report_open(file, &author, FACT_READ, rule, outcome, class, 0);
			}
		}
		return 0;
	}

	if (writes || author.kind == AUTHOR_STRANGER) {
		class = door_class(dentry, BPF_CORE_READ(dentry, d_parent, d_inode), service);
		if (!class && (mode & S_IFMT) == S_IFREG && is_restricted_service(&author, service))
			class = class_of_tree(dentry, service);
	}

	if (author.kind == AUTHOR_STRANGER) {
		if (!is_restricted_stranger(&author))
			return 0;
		return open_as_stranger(file, &author, mode, writes, class);
	}

	if (is_restricted_service(&author, service)) {
		__u64 magic = BPF_CORE_READ(inode, i_sb, s_magic);
		__u32 power = 0;

		if ((mode & S_IFMT) == S_IFBLK)
			power = POWER_RAW_DISK;
		else if (magic == CGROUP2_MAGIC &&
			 !(service && (service->flags & (SERVICE_RUNTIME | SERVICE_MANAGER))))
			power = POWER_GROUPS;
		else if (magic == SYSFS_MAGIC || magic == BINFMTFS_MAGIC || magic == DEBUGFS_MAGIC ||
			 magic == TRACEFS_MAGIC || magic == SECURITYFS_MAGIC ||
			 magic == CONFIGFS_MAGIC || magic == EFIVARFS_MAGIC ||
			 (magic == PROC_MAGIC && in_proc_sys(dentry)))
			power = POWER_SETTINGS;
		// systemd puts a unit into its group from inside the unit.
		if (power == POWER_GROUPS && is_arranging())
			power = 0;
		if (power && service && !(service->powers & (1ULL << power))) {
			outcome = decide_habit(RULE_POWER, service, false);
			return outcome ? report_open(file, &author, FACT_POWER, RULE_POWER,
						     outcome, 0, power) : 0;
		}
	}
	if (!class || (mode & S_IFMT) != S_IFREG)
		return 0;
	outcome = decide_door(&author, service, class, &rule);
	return outcome ? report_open(file, &author, FACT_DOOR, rule, outcome, class,
				     DOOR_OPENED) : 0;
}

// ---------------------------------------------------------------------------
// Powers

SEC("lsm/capable")
int BPF_PROG(on_capable, const struct cred *cred, struct user_namespace *ns, int cap,
	     unsigned int opts, int ret)
{
	struct author author;
	struct service *service;
	struct fact *fact;
	__u32 rule, outcome;

	if (ret)
		return ret;
	current_author(&author);
	if (author.kind == AUTHOR_SYSTEM || author.kind == AUTHOR_OWNER)
		return 0;

	if (author.kind == AUTHOR_STRANGER) {
		if (!is_restricted_stranger(&author))
			return 0;
		rule = RULE_STRANGER;
		service = NULL;
	} else {
		switch (cap) {
		case CAP_SETFCAP:
		case CAP_NET_ADMIN:
		case CAP_SYS_MODULE:
		case CAP_SYS_RAWIO:
		case CAP_SYS_PTRACE:
		case CAP_SYS_ADMIN:
		case CAP_SYS_BOOT:
		case CAP_SYS_TIME:
		case CAP_MAC_OVERRIDE:
		case CAP_MAC_ADMIN:
		case CAP_PERFMON:
		case CAP_BPF:
			break;
		default:
			return 0;
		}
		// Asking whether a power is there is not using it.
		if ((opts & CAP_OPT_NOAUDIT) || BPF_CORE_READ(ns, level) != 0)
			return 0;
		if (is_prepared(&author))
			return 0;
		service = service_of(&author);
		if (!is_restricted_service(&author, service))
			return 0;
		if (service && service->powers & (1ULL << (cap & 63)))
			return 0;
		rule = RULE_POWER;
	}
	outcome = rule == RULE_POWER ? decide_habit(rule, service, false) : decide(rule);
	if (!outcome)
		return 0;
	if (!(opts & CAP_OPT_NOAUDIT) && worth_reporting(&author, FACT_POWER, cap, 0)) {
		fact = start_fact(&author, FACT_POWER);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->detail = cap;
			fact->service = service ? service->id : 0;
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/userns_create")
int BPF_PROG(on_namespace, const struct cred *cred, int ret)
{
	struct author author;
	struct fact *fact;
	__u32 outcome;

	if (ret)
		return ret;
	current_author(&author);
	if (!is_restricted_stranger(&author))
		return 0;
	outcome = decide(RULE_STRANGER);
	if (!outcome)
		return 0;
	if (worth_reporting(&author, FACT_NAMESPACE, 0, 0)) {
		fact = start_fact(&author, FACT_NAMESPACE);
		if (fact) {
			fact->rule = RULE_STRANGER;
			fact->outcome = outcome;
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

// The number of a deleted file is soon given to a new one, which must not
// inherit what the old one was guarded as.
SEC("lsm/inode_free_security")
int BPF_PROG(on_inode_gone, struct inode *inode)
{
	struct inode_key key;

	if (BPF_CORE_READ(inode, i_nlink))
		return 0;
	key = key_of(inode);
	bpf_map_delete_elem(&doors, &key);
	bpf_map_delete_elem(&above, &key);
	bpf_map_delete_elem(&trees, &key);
	bpf_map_delete_elem(&sockets, &key);
	return 0;
}

// Powers that no capability check tells apart from harmless ones.
static __always_inline int use_power(__u32 power)
{
	struct author author;
	struct service *service;
	struct fact *fact;
	__u32 outcome;

	current_author(&author);
	service = service_of(&author);
	if (!service || !is_restricted_service(&author, service) ||
	    (service->powers & (1ULL << power)))
		return 0;
	// What a container mounts is its own business, and systemd arranges the
	// view of a unit from inside the unit.
	if (power == POWER_MOUNT) {
		if (service->flags & SERVICE_CONTAINER)
			return 0;
		if (is_arranging())
			return 0;
	}
	outcome = decide_habit(RULE_POWER, service, false);
	if (!outcome)
		return 0;
	if (worth_reporting(&author, FACT_POWER, power, 0)) {
		fact = start_fact(&author, FACT_POWER);
		if (fact) {
			fact->rule = RULE_POWER;
			fact->outcome = outcome;
			fact->detail = power;
			fact->service = service->id;
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/sb_mount")
int BPF_PROG(on_mount, const char *device, const struct path *path, const char *type,
	     unsigned long flags, void *data, int ret)
{
	return ret ? ret : use_power(POWER_MOUNT);
}

SEC("lsm/move_mount")
int BPF_PROG(on_move_mount, const struct path *from, const struct path *to, int ret)
{
	return ret ? ret : use_power(POWER_MOUNT);
}

// Putting characters into a terminal as if they had been typed there.
#define TIOCSTI 0x5412
#define TIOCLINUX 0x541c

SEC("lsm/file_ioctl")
int BPF_PROG(on_ioctl, struct file *file, unsigned int command, unsigned long arg, int ret)
{
	if (ret || (command != TIOCSTI && command != TIOCLINUX))
		return ret;
	return use_power(POWER_TYPE);
}

static __always_inline bool is_guarded(const struct author *author)
{
	struct service *service = service_of(author);

	return service && (service->flags & SERVICE_GUARDED);
}

// One process acting on another.
static __always_inline int touch_process(struct task_struct *target, __u32 kind, __u32 detail,
					 bool guard_only_vigil)
{
	struct task_state *state = bpf_task_storage_get(&tasks, target, 0, 0);
	struct author author, other = {};
	struct service *service;
	struct fact *fact;
	__u32 rule, outcome;

	current_author(&author);
	if (state)
		other = state->author;
	// A unit may look into its own processes, but not into the one that
	// systemd still prepares it with.
	if (other.kind && other.kind == author.kind && other.origin == author.origin &&
	    !((other.flags & ~author.flags) & AUTHOR_ARRANGING))
		return 0;

	service = service_of(&author);
	if (is_restricted_stranger(&author))
		rule = RULE_STRANGER;
	else if (!is_restricted_service(&author, service))
		return 0;
	else if ((other.flags & AUTHOR_VIGIL) || is_guarded(&other))
		rule = RULE_SELF;
	else if (guard_only_vigil || !service ||
		 (service->powers & (1ULL << CAP_SYS_PTRACE)))
		return 0;
	else
		rule = RULE_POWER;

	outcome = rule == RULE_POWER ? decide_habit(rule, service, false) : decide(rule);
	if (!outcome)
		return 0;
	if (worth_reporting(&author, kind, detail, target->tgid)) {
		fact = start_fact(&author, kind);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->detail = detail;
			fact->service = service ? service->id : 0;
			if (state)
				bpf_probe_read_kernel_str(fact->path, PROGRAM_LEN, state->program);
			bpf_probe_read_kernel_str(fact->name, 16, target->comm);
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/task_kill")
int BPF_PROG(on_signal, struct task_struct *target, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret || sig == 0)
		return ret;
	return touch_process(target, FACT_SIGNAL, sig, true);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(on_inspect, struct task_struct *target, unsigned int mode, int ret)
{
	if (ret || !(mode & PTRACE_MODE_ATTACH))
		return ret;
	return touch_process(target, FACT_INSPECT, mode, false);
}

// ---------------------------------------------------------------------------
// Local sockets

static const char sock_docker[] = "docker.sock";
static const char sock_containerd[] = "containerd.sock";
static const char sock_bus[] = "system_bus_socket";
static const char sock_private[] = "private";
static const char sock_run[] = "run";
static const char sock_containerd_dir[] = "containerd";
static const char sock_dbus_dir[] = "dbus";
static const char sock_systemd_dir[] = "systemd";
static const char sock_vigil_dir[] = "vigil";
static const char sock_recover_dir[] = "vigil-recover";
static const char sock_recover[] = "recover.sock";
static const char sock_login[] = "login.sock";
static const char sock_answers[] = "answers.sock";
static const char sock_node_dir[] = "vigil-node";
static const char sock_node[] = "node.sock";
static const char sock_bus_leaf[] = "bus";
static const char sock_user_dir[] = "user";

static __always_inline bool dentry_named(struct dentry *dentry, const char *want)
{
	char name[24] = {};

	if (!dentry || bpf_probe_read_kernel_str(name, sizeof(name),
						 BPF_CORE_READ(dentry, d_name.name)) <= 0)
		return false;
	return bpf_strncmp(name, sizeof(name), want) == 0;
}

static __always_inline bool is_filesystem_root(struct dentry *dentry)
{
	struct dentry *up;

	if (!dentry)
		return false;
	up = BPF_CORE_READ(dentry, d_parent);
	return up == dentry || dentry_named(dentry, "/");
}

static __always_inline bool under_run(struct dentry *dentry)
{
	struct dentry *up;

	if (!dentry_named(dentry, sock_run))
		return false;
	up = BPF_CORE_READ(dentry, d_parent);
	return up && is_filesystem_root(up);
}

// The class of a socket found by its path when the sensor has not seen this
// inode yet, such as one a daemon made when it restarted. The path from /run
// is checked so a file named like a socket under another folder is not
// mistaken for it.
static __always_inline __u32 class_of_socket_path(struct dentry *dentry)
{
	struct dentry *parent, *grand, *great, *top;

	if (!dentry)
		return 0;
	parent = BPF_CORE_READ(dentry, d_parent);
	if (!parent || parent == dentry)
		return 0;
	grand = BPF_CORE_READ(parent, d_parent);
	if (!grand || grand == parent)
		return 0;
	if (dentry_named(dentry, sock_docker) && dentry_named(parent, sock_run) && under_run(parent))
		return SOCKET_DOCKER;
	if (dentry_named(dentry, sock_containerd) && dentry_named(parent, sock_containerd_dir) &&
	    dentry_named(grand, sock_run) && under_run(grand))
		return SOCKET_CONTAINERD;
	if (dentry_named(dentry, sock_bus) && dentry_named(parent, sock_dbus_dir) &&
	    dentry_named(grand, sock_run) && under_run(grand))
		return SOCKET_BUS;
	if (dentry_named(dentry, sock_private) && dentry_named(parent, sock_systemd_dir) &&
	    dentry_named(grand, sock_run) && under_run(grand))
		return SOCKET_SYSTEMD;
	if (dentry_named(parent, sock_vigil_dir) && dentry_named(grand, sock_run) && under_run(grand)) {
		if (dentry_named(dentry, sock_login) || dentry_named(dentry, sock_answers))
			return SOCKET_VIGIL;
	}
	if (dentry_named(dentry, sock_node) && dentry_named(parent, sock_node_dir) &&
	    dentry_named(grand, sock_run) && under_run(grand))
		return SOCKET_NODE;
	if (dentry_named(dentry, sock_recover) && dentry_named(parent, sock_recover_dir) &&
	    dentry_named(grand, sock_run) && under_run(grand))
		return SOCKET_PUBLIC;
	// The systemd of an account: /run/user/<uid>/systemd/private and
	// /run/user/<uid>/bus.
	great = BPF_CORE_READ(grand, d_parent);
	if (great && great != grand) {
		top = BPF_CORE_READ(great, d_parent);
		if (top && great != top) {
			if (dentry_named(dentry, sock_private) && dentry_named(parent, sock_systemd_dir) &&
			    dentry_named(great, sock_user_dir) && dentry_named(top, sock_run) && under_run(top))
				return SOCKET_SYSTEMD;
			if (dentry_named(dentry, sock_bus_leaf) && dentry_named(great, sock_user_dir) &&
			    dentry_named(top, sock_run) && under_run(top))
				return SOCKET_SYSTEMD;
		}
	}
	return 0;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(on_local_connect, struct sock *sock, struct sock *other, struct sock *newsk, int ret)
{
	struct unix_sock *peer = (struct unix_sock *)other;
	struct connection *made;
	struct dentry *dentry;
	struct inode *inode;
	struct inode_key key = {};
	struct author author;
	struct service *service;
	struct fact *fact;
	__u32 *known, class = 0, rule, outcome;

	if (ret)
		return ret;
	dentry = BPF_CORE_READ(peer, path.dentry);
	inode = dentry ? BPF_CORE_READ(dentry, d_inode) : NULL;
	if (inode) {
		key = key_of(inode);
		known = bpf_map_lookup_elem(&sockets, &key);
		if (known)
			class = *known;
	}
	if (!class) {
		made = bpf_sk_storage_get(&connections, other, 0, 0);
		if (made)
			class = made->class;
	}
	if (!class && dentry)
		class = class_of_socket_path(dentry);
	// systemd does whatever root asks for over the bus.
	if (class == SOCKET_BUS && !(__u32)bpf_get_current_uid_gid())
		class = SOCKET_SYSTEMD;
	current_author(&author);

	if (class == SOCKET_DOCKER || class == SOCKET_CONTAINERD) {
		struct connection *connection =
			bpf_sk_storage_get(&connections, sock, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);

		if (connection)
			connection->class = class;
	}

	if (is_restricted_stranger(&author)) {
		if (class == SOCKET_PUBLIC)
			return 0;
		made = bpf_sk_storage_get(&connections, other, 0, 0);
		if (made && made->made_by == author.origin)
			return 0;
		rule = RULE_STRANGER;
		service = NULL;
	} else if (author.kind == AUTHOR_STRANGER) {
		// sshd, setting up a stranger's session, needs the login manager
		// and nothing that starts containers.
		if (class != SOCKET_DOCKER && class != SOCKET_CONTAINERD)
			return 0;
		rule = RULE_STRANGER;
		service = NULL;
	} else {
		if (is_prepared(&author))
			return 0;
		service = service_of(&author);
		if (!class || class == SOCKET_PUBLIC || !is_restricted_service(&author, service))
			return 0;
		if (service ? service->reach & (1U << (class & 31)) :
			      class == SOCKET_VIGIL)
			return 0;
		// sshd, setting up a robot's session.
		if ((author.flags & AUTHOR_ARRIVING) && class == SOCKET_SYSTEMD &&
		    !(__u32)bpf_get_current_uid_gid())
			return 0;
		rule = class == SOCKET_VIGIL ? RULE_SELF : RULE_REACH;
	}
	outcome = rule == RULE_REACH ? decide_habit(rule, service, class == SOCKET_BUS) :
				      decide(rule);
	if (!outcome)
		return 0;
	if (worth_reporting(&author, FACT_REACH, class, mix(key.inode, key.device))) {
		fact = start_fact(&author, FACT_REACH);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->class = class;
			fact->inode = key;
			fact->service = service ? service->id : 0;
			if (dentry)
				bpf_probe_read_kernel_str(fact->name, sizeof(fact->name),
							  BPF_CORE_READ(dentry, d_name.name));
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

static __always_inline bool asks_for_change(const char start[4])
{
	return (start[0] == 'P' && (start[1] == 'O' || start[1] == 'U' || start[1] == 'A')) ||
	       (start[0] == 'D' && start[1] == 'E' && start[2] == 'L');
}

static __always_inline void remember_asker(struct msghdr *msg, __u32 class)
{
	struct author author;
	struct asker *asker;
	__u8 type = BPF_CORE_READ(msg, msg_iter.iter_type);
	void *from = NULL;
	char start[4] = {};
	__u64 origin;

	// Clients write their request from user memory, either directly or
	// through one level of vectors.
	if (type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		from = BPF_CORE_READ(msg, msg_iter.ubuf);
	} else if (type == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
		const struct iovec *vector = BPF_CORE_READ(msg, msg_iter.__iov);

		from = BPF_CORE_READ(vector, iov_base);
	}
	if (!from || bpf_probe_read_user(start, sizeof(start), from))
		return;
	if (class == SOCKET_DOCKER && !asks_for_change(start))
		return;

	current_author(&author);
	origin = author.origin;
	asker = bpf_map_lookup_elem(&askers, &origin);
	if (!asker) {
		// Built in place: the value is too large for the stack.
		static const struct asker empty;

		bpf_map_update_elem(&askers, &origin, &empty, BPF_NOEXIST);
		asker = bpf_map_lookup_elem(&askers, &origin);
		if (!asker)
			return;
	}
	asker->at = bpf_ktime_get_boot_ns();
	asker->author = author;
	asker->pid = bpf_get_current_pid_tgid() >> 32;
	asker->class = class;
	asker->changes++;
	trace_steps(asker->chain);
}

// ---------------------------------------------------------------------------
// Internet

static __always_inline bool is_public4(__be32 address)
{
	__u32 ip = bpf_ntohl(address);

	if (ip == 0 || (ip >> 24) == 127 || (ip >> 24) == 10)
		return false;
	if ((ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8)
		return false;
	if ((ip >> 22) == (100 << 2 | 1) || (ip >> 28) >= 14)
		return false;
	return true;
}

static __always_inline bool is_public6(const __u8 *address)
{
	__u32 words[4];

	__builtin_memcpy(words, address, sizeof(words));
	if (words[0] == 0 && words[1] == 0) {
		if (words[2] == bpf_htonl(0xffff))
			return is_public4(words[3]);
		if (words[2] == 0 && bpf_ntohl(words[3]) <= 1)
			return false;
	}
	if ((address[0] & 0xfe) == 0xfc || address[0] == 0xff)
		return false;
	if (address[0] == 0xfe && (address[1] & 0xc0) == 0x80)
		return false;
	return true;
}

static __always_inline int go_out(const void *address)
{
	struct sockaddr_in6 to = {};
	struct author author;
	struct service *service = NULL;
	struct fact *fact;
	__u8 where[16] = {};
	__u16 port;
	__u32 rule, outcome;

	current_author(&author);
	if (author.kind == AUTHOR_SYSTEM || author.kind == AUTHOR_OWNER)
		return 0;
	if (author.kind == AUTHOR_SERVICE) {
		if (is_prepared(&author))
			return 0;
		service = service_of(&author);
		if (!is_restricted_service(&author, service))
			return 0;
		if (service && service->flags & SERVICE_GOES_OUT)
			return 0;
	}

	bpf_probe_read_kernel(&to.sin6_family, sizeof(to.sin6_family), address);
	if (to.sin6_family == AF_INET) {
		struct sockaddr_in to4 = {};

		bpf_probe_read_kernel(&to4, sizeof(to4), address);
		// A stranger gets no connections at all, except to this host.
		if (author.kind == AUTHOR_SERVICE ? !is_public4(to4.sin_addr) :
						    (bpf_ntohl(to4.sin_addr) >> 24) == 127)
			return 0;
		__builtin_memcpy(where, &to4.sin_addr, 4);
		port = bpf_ntohs(to4.sin_port);
	} else if (to.sin6_family == AF_INET6) {
		bpf_probe_read_kernel(&to, sizeof(to), address);
		if (!is_public6(to.sin6_addr))
			return 0;
		__builtin_memcpy(where, to.sin6_addr, 16);
		port = bpf_ntohs(to.sin6_port);
	} else {
		return 0;
	}

	// Looking up a name connects to port 0 of each address it finds, to see
	// which can be reached. Nothing is sent.
	if (!port)
		return 0;
	rule = author.kind == AUTHOR_STRANGER ? RULE_STRANGER : RULE_OUTBOUND;
	outcome = rule == RULE_OUTBOUND ? decide_habit(rule, service, true) : decide(rule);
	if (!outcome)
		return 0;
	if (worth_reporting(&author, FACT_OUTBOUND, port,
			    mix(*(__u64 *)where, *(__u64 *)(where + 8)))) {
		fact = start_fact(&author, FACT_OUTBOUND);
		if (fact) {
			fact->rule = rule;
			fact->outcome = outcome;
			fact->service = service ? service->id : 0;
			fact->family = to.sin6_family;
			fact->port = port;
			__builtin_memcpy(fact->address, where, sizeof(fact->address));
			fact->steps = trace_steps(fact->chain);
			bpf_ringbuf_submit(fact, 0);
		}
	}
	return answer(outcome);
}

SEC("lsm/socket_connect")
int BPF_PROG(on_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	return ret ? ret : go_out(address);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(on_send, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	struct sock *sk;
	void *name;

	if (ret)
		return ret;
	sk = sock->sk;
	if (sk && BPF_CORE_READ(sk, __sk_common.skc_family) == AF_UNIX) {
		struct connection *connection = bpf_sk_storage_get(&connections, sk, 0, 0);

		if (connection)
			remember_asker(msg, connection->class);
		return 0;
	}
	// A datagram can name its destination without connecting first.
	name = BPF_CORE_READ(msg, msg_name);
	return name ? go_out(name) : 0;
}

SEC("lsm/socket_listen")
int BPF_PROG(on_listen, struct socket *sock, int backlog, int ret)
{
	struct sock *sk = sock->sk;
	struct author author;
	struct fact *fact;
	__u16 family, port;

	if (ret || !sk)
		return ret;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	current_author(&author);
	if (family == AF_UNIX && (author.kind == AUTHOR_STRANGER || author.kind == AUTHOR_OWNER)) {
		struct connection *made = bpf_sk_storage_get(&connections, sk, 0,
							     BPF_LOCAL_STORAGE_GET_F_CREATE);

		if (made) {
			made->made_by = author.origin;
			made->class = author.kind == AUTHOR_OWNER ? SOCKET_LOGIN : 0;
		}
		return 0;
	}
	if (family != AF_INET && family != AF_INET6)
		return 0;
	if (author.kind == AUTHOR_SERVICE) {
		__u8 one = 1;

		bpf_map_update_elem(&serving, &author.origin, &one, BPF_ANY);
	}
	port = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (!worth_reporting(&author, FACT_LISTEN, port, family))
		return 0;
	fact = start_fact(&author, FACT_LISTEN);
	if (fact) {
		fact->outcome = OUTCOME_SEEN;
		fact->family = family;
		fact->port = port;
		if (family == AF_INET) {
			__be32 address = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);

			__builtin_memcpy(fact->address, &address, sizeof(address));
		} else {
			struct in6_addr address = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);

			__builtin_memcpy(fact->address, &address, sizeof(address));
		}
		fact->steps = trace_steps(fact->chain);
		bpf_ringbuf_submit(fact, 0);
	}
	return 0;
}
