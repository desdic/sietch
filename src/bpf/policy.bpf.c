// The eBPF LSM layer: decides which files, addresses and sockets the
// container may use. Loaded once per container by src/lsm.rs.
//
// Every program first checks that the current task is in the container's
// cgroup, so nothing else on the host is affected.
//
// The programs are deliberately not sleepable, because LPM tries may not be
// usable from sleepable programs.

#include <linux/bpf.h>
#include <stdbool.h>
#include <stddef.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define EEXIST 17
#define EINVAL 22
#define PATH_MAX 4096
#define NAME_SIZE 256
#define MAX_DEPTH 64
#define DELETED " (deleted)"
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_SETID 06000 // setuid and setgid
#define RENAME_EXCHANGE 2
#define MNT_READONLY 0x40
#define PROC_SUPER_MAGIC 0x9fa0
#define PROT_WRITE 2
#define PROT_EXEC 4
#define VM_EXEC 4
// The longest key an LPM trie supports. Longer paths match on their start.
#define KEY_SIZE 256
#define EXEC_OPEN 0x20 // __FMODE_EXEC, which user space cannot set
#define O_TRUNC 01000
#define FMODE_READ 1
#define FMODE_WRITE 2
#define SIGKILL 9

#define AF_UNSPEC 0
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPPROTO_UDP 17
#define SIN_LEN 16
#define SIN6_LEN 24

// Kernel types, reduced to the fields used here. CO-RE finds the real offsets.
#define KERNEL __attribute__((preserve_access_index))
// clang-format off
struct qstr { const unsigned char *name; } KERNEL;
struct hlist_bl_node { struct hlist_bl_node **pprev; } KERNEL;
struct vm_area_struct { unsigned long vm_flags; } KERNEL;
struct super_block { unsigned long s_magic; } KERNEL;
struct inode { unsigned short i_mode; unsigned int i_nlink; } KERNEL;
struct dentry {
	struct hlist_bl_node d_hash;
	struct qstr d_name;
	struct super_block *d_sb;
	struct dentry *d_parent;
	struct inode *d_inode;
} KERNEL;
struct vfsmount { struct dentry *mnt_root; int mnt_flags; } KERNEL;
struct mount {
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
} KERNEL;
struct path { struct vfsmount *mnt; struct dentry *dentry; } KERNEL;
struct fs_struct { struct path root; } KERNEL;
struct file { unsigned int f_mode; unsigned int f_flags; struct path f_path; } KERNEL;
struct kernfs_node { __u64 id; } KERNEL;
struct cgroup { struct kernfs_node *kn; } KERNEL;
struct sock_cgroup_data { struct cgroup *cgroup; } KERNEL;
struct in6_addr { __u8 bytes[16]; }; // copied as a whole, so no field lookup
struct sock_common {
	unsigned short skc_family;
	__be32 skc_rcv_saddr;
	__u16 skc_num;
	struct in6_addr skc_v6_rcv_saddr;
} KERNEL;
struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
	struct sock_cgroup_data sk_cgrp_data;
} KERNEL;
struct socket { struct sock *sk; } KERNEL;
struct msghdr { void *msg_name; int msg_namelen; } KERNEL;
struct thread_info { __u32 status; } KERNEL;
struct task_struct { struct thread_info thread_info; struct fs_struct *fs; } KERNEL;
// clang-format on
struct linux_binprm;
struct pt_regs;
struct sockaddr;

// Writes the path as the current task sees it, and returns its length with the
// NUL. Since Linux 6.12, and only for LSM programs.
extern int bpf_path_d_path(const struct path *path, char *buf, size_t buf__sz) __ksym __weak;

// Everything below up to the maps is shared with src/lsm.rs.
enum op {
	OP_READ = 1,
	OP_WRITE = 2,
	OP_EXEC = 4,
	OP_CONNECT = 8,
	OP_BIND = 16,
	OP_LINK = 32,
	OP_SOCKET = 64,
	OP_UNIX = 128,
	// Marks directories above a path that has other rules. Renaming one, or
	// putting another in its place, would change which files those apply to.
	OP_PINNED = 256,
	// Added in dry runs when a name in a directory is created or removed.
	OP_ENTRY = 512,
	OP_EGRESS = 1024,
	OP_SYSCALL = 2048,
	OP_MEMORY = 4096,
	// Only in dry runs: a file that could be written was mapped as code.
	OP_MAPPED = 8192,
	OP_SETID = 16384,
};

// The egress firewall keeps its rules in `addresses` too. In place of an
// operation, these have the IP protocol, where 0 stands for any.
#define EGRESS_ALLOW 0x4000
#define EGRESS_DENY 0x8000

// RECORD is for dry runs: allow everything and remember it in `records`.
enum { DENY = 0, LOG = 1, KILL = 2, RECORD = 3 };

struct config {
	__u64 cgroup_id;
	__u32 cgroup_level;
	__u32 on_violation;
	__u32 allow_host_unix;
	__u32 init_pid;
	__u32 own_network;
	__u32 allow_write_exec;
};

struct state {
	__u32 active; // set once the sandbox is ready to start the program
	__u32 started; // the program has replaced sietch
	__u64 lost_events;
	__u32 foreign_abi;
	__u32 unused;
};

struct path_key {
	__u32 prefixlen;
	char data[KEY_SIZE];
};

struct addr_key {
	__u32 prefixlen;
	__u16 op;
	__u16 family;
	__u16 port; // host byte order; 0 stands for any port
	__u8 addr[16];
	__u16 unused;
};

// One use of a file, address or socket.
struct record {
	__u32 op;
	__u16 family;
	__u16 port;
	__u8 addr[16];
	char path[KEY_SIZE];
};

struct event {
	__u32 pid;
	char comm[16];
	struct record access;
};

// In its own section, because the compiler adds constants to plain .rodata.
const volatile struct config config SEC(".rodata.config") = {};
struct state state = {};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct path_key);
	__type(value, __u32);
} paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct addr_key);
	__type(value, __u32);
} addresses SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

// Too big for the stack. It is per task rather than per CPU, because these
// programs can be preempted, and another task must not overwrite the path.
struct scratch {
	struct path_key key;
	struct record record;
	char path[PATH_MAX + 1 + NAME_SIZE];
	const unsigned char *names[MAX_DEPTH]; // for walk_path
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct scratch);
} scratches SEC(".maps");

static __always_inline bool contained(void)
{
	return state.active &&
	       bpf_get_current_ancestor_cgroup_id(config.cgroup_level) == config.cgroup_id;
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct record);
	__type(value, __u32);
} records SEC(".maps");

#define MAX_SYSCALLS 1024

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u32);
} syscalls SEC(".maps");

static __always_inline struct scratch *get_scratch(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();

	return bpf_task_storage_get(&scratches, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

static __always_inline void remember(__u32 op, const char *path, const struct addr_key *addr)
{
	struct scratch *s = get_scratch();
	__u32 one = 1;
	long err;

	if (!s) {
		__sync_fetch_and_add(&state.lost_events, 1);

		return;
	}

	__builtin_memset(&s->record, 0, sizeof(s->record));
	s->record.op = op;
	if (path) {
		bpf_probe_read_kernel_str(s->record.path, sizeof(s->record.path), path);
	}
	if (addr) {
		s->record.family = addr->family;
		s->record.port = addr->port;
		bpf_probe_read_kernel(s->record.addr, sizeof(s->record.addr), addr->addr);
	}
	err = bpf_map_update_elem(&records, &s->record, &one, BPF_NOEXIST);
	if (err && err != -EEXIST) {
		__sync_fetch_and_add(&state.lost_events, 1);
	}
}

// Log a violation and return the verdict for it.
static __noinline int violation(__u32 op, const char *path, const struct addr_key *addr)
{
	struct event *event;

	if (config.on_violation == RECORD) {
		remember(op, path, addr);

		return 0;
	}

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (event) {
		__builtin_memset(event, 0, sizeof(*event));
		event->pid = bpf_get_current_pid_tgid() >> 32;
		event->access.op = op;
		bpf_get_current_comm(event->comm, sizeof(event->comm));
		if (path) {
			bpf_probe_read_kernel_str(event->access.path, sizeof(event->access.path),
						  path);
		}
		if (addr) {
			event->access.family = addr->family;
			event->access.port = addr->port;
			bpf_probe_read_kernel(event->access.addr, sizeof(event->access.addr),
					      addr->addr);
		}
		bpf_ringbuf_submit(event, 0);
	} else {
		__sync_fetch_and_add(&state.lost_events, 1);
	}

	if (config.on_violation == LOG) {
		return 0;
	}

	if (config.on_violation == KILL) {
		bpf_send_signal(SIGKILL);
	}

	return -EPERM;
}

// ---- Files -----------------------------------------------------------------

// What the profile allows for the path in s->path; len includes the NUL.
static __always_inline __u32 allowed_ops(struct scratch *s, __u32 len)
{
	__u32 *ops;

	if (len > KEY_SIZE) {
		len = KEY_SIZE;
	}
	s->key.prefixlen = len * 8;
	bpf_probe_read_kernel(s->key.data, KEY_SIZE, s->path);
	ops = bpf_map_lookup_elem(&paths, &s->key);

	return ops ? *ops : 0;
}

// The same for s->path, which get_path made from this path. The kernel adds
// DELETED to it if the file was deleted or replaced while something still refers
// to it. The rules for its name then still apply.
static __always_inline __u32 allowed_ops_for(const struct path *path, struct scratch *s, __u32 len)
{
	char ending[sizeof(DELETED)];
	__u32 end = len - sizeof(DELETED); // both include the NUL
	__u32 ops;

	// A name can also end like this by itself, so check that it is gone.
	if (len <= sizeof(DELETED) || BPF_CORE_READ(path, dentry, d_hash.pprev)) {
		return allowed_ops(s, len);
	}

	if (end >= PATH_MAX) {
		return 0; // cannot happen, but the verifier does not know that
	}
	// Keeps the compiler from using it before the check, which the verifier of
	// Linux 6.8 does not understand.
	barrier_var(end);
	if (bpf_probe_read_kernel(ending, sizeof(ending), &s->path[end]) ||
	    __builtin_memcmp(ending, DELETED, sizeof(DELETED))) {
		return allowed_ops(s, len);
	}

	s->path[end] = 0;
	ops = allowed_ops(s, end + 1);
	s->path[end] = DELETED[0]; // for the log, and for dry runs

	return ops;
}

// Where a program gets its paths from.
enum source {
	KFUNC_OR_HELPER,
	HELPER, // the kfunc is only for LSM programs
	KFUNC_OR_WALK, // before Linux 6.12, the helper is not for all of them
};

struct walk {
	struct scratch *s;
	struct dentry *dentry;
	struct vfsmount *mnt;
	struct dentry *root;
	struct vfsmount *root_mnt;
	__u32 depth; // names that are not in the path yet
	__u32 end; // of the path so far
	bool ok;
};

// Go up one directory, or from a mount to the one it is on.
static long walk_up(__u32 i, struct walk *w)
{
	__u32 depth = w->depth;
	struct dentry *dentry = w->dentry;
	struct vfsmount *mnt = w->mnt;

	if (dentry == w->root && mnt == w->root_mnt) {
		w->ok = true;

		return 1;
	}

	if (dentry == BPF_CORE_READ(mnt, mnt_root)) {
		__u64 offset = bpf_core_field_offset(struct mount, mnt);
		struct mount *mount = (void *)mnt - offset;
		struct mount *parent = BPF_CORE_READ(mount, mnt_parent);

		if (parent == mount) {
			return 1; // not below the root directory
		}

		w->dentry = BPF_CORE_READ(mount, mnt_mountpoint);
		w->mnt = (void *)parent + offset;

		return 0;
	}

	if (depth >= MAX_DEPTH) {
		return 1;
	}

	w->s->names[depth] = BPF_CORE_READ(dentry, d_name.name);
	w->depth = depth + 1;
	w->dentry = BPF_CORE_READ(dentry, d_parent);

	return 0;
}

// Add the next name to the path.
static long walk_down(__u32 i, struct walk *w)
{
	__u32 depth = w->depth - 1;
	__u32 end = w->end;
	long len;

	if (depth >= MAX_DEPTH) {
		w->ok = true; // that was the last one

		return 1;
	}

	if (end >= PATH_MAX - NAME_SIZE) {
		return 1;
	}

	w->s->path[end] = '/';
	len = bpf_probe_read_kernel_str(&w->s->path[end + 1], NAME_SIZE, w->s->names[depth]);
	if (len <= 1 || len > NAME_SIZE) {
		return 1;
	}

	w->depth = depth;
	w->end = end + len; // the slash, and the name without its NUL

	return 0;
}

// Build the path from the names of the directories. Unlike the kernel's own
// functions, this takes no locks, so a path that is renamed at the same time
// can come out mixed. That is why it is only used for creating names: opening
// the new file is checked again, with an exact path.
static __always_inline long walk_path(const struct path *path, struct scratch *s)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct walk w = {
		.s = s,
		.dentry = BPF_CORE_READ(path, dentry),
		.mnt = BPF_CORE_READ(path, mnt),
		.root = BPF_CORE_READ(task, fs, root.dentry),
		.root_mnt = BPF_CORE_READ(task, fs, root.mnt),
	};
	__u32 end;

	bpf_loop(2 * MAX_DEPTH, walk_up, &w, 0);
	if (!w.ok) {
		return -EINVAL;
	}

	w.ok = false;
	bpf_loop(MAX_DEPTH + 1, walk_down, &w, 0);
	if (!w.ok) {
		return -EINVAL;
	}

	end = w.end;
	if (end == 0) {
		s->path[0] = '/';
		end = 1;
	}
	if (end >= PATH_MAX) {
		return -EINVAL;
	}

	s->path[end] = 0;

	return end + 1;
}

// The kernel removes the branches that it cannot run when it loads a program.
static __always_inline long get_path(const struct path *path, struct scratch *s, enum source source)
{
	if (source != HELPER && bpf_ksym_exists(bpf_path_d_path)) {
		return bpf_path_d_path(path, s->path, PATH_MAX);
	}

	if (source == KFUNC_OR_WALK) {
		return walk_path(path, s);
	}

	return bpf_d_path((struct path *)path, s->path, PATH_MAX);
}

static __always_inline int check_path_in(const struct path *path, __u32 need, bool early)
{
	struct scratch *s = get_scratch();
	long len;
	__u32 missing;

	if (!s) {
		// Early programs can fail to get this if another task was interrupted
		// here. Pass it on then: file_open and path_truncate still refuse.
		return early ? 0 : violation(need, NULL, NULL);
	}

	len = get_path(path, s, early ? HELPER : KFUNC_OR_HELPER);
	if (len <= 0) {
		return violation(need, NULL, NULL);
	}

	// Pipes and other objects without a file, reopened through /proc/self/fd.
	if (s->path[0] != '/' && !(need & OP_EXEC)) {
		return 0;
	}

	missing = need & ~allowed_ops_for(path, s, len);

	return missing ? violation(missing, s->path, NULL) : 0;
}

static __always_inline int check_path(const struct path *path, __u32 need)
{
	return check_path_in(path, need, false);
}

// Put the path of an entry in dir into s->path and return what is allowed.
static __always_inline int entry_ops_from(struct scratch *s, const struct path *dir,
					  struct dentry *dentry, enum source source)
{
	long len = get_path(dir, s, source);
	__u32 end;

	if (len <= 1) {
		return 0;
	}

	end = len - 1;
	if (end == 1) { // the root directory already ends in a slash
		end = 0;
	}
	if (end >= PATH_MAX) {
		return 0; // cannot happen, but the verifier does not know that
	}
	s->path[end] = '/';
	len = bpf_probe_read_kernel_str(&s->path[end + 1], NAME_SIZE,
					BPF_CORE_READ(dentry, d_name.name));

	return len <= 0 ? 0 : allowed_ops(s, end + 1 + len);
}

static __always_inline int entry_ops(struct scratch *s, const struct path *dir,
				     struct dentry *dentry)
{
	return entry_ops_from(s, dir, dentry, KFUNC_OR_HELPER);
}

// What is allowed for everything in a directory, except where a more specific
// rule allows more.
static __always_inline int ops_inside(struct scratch *s, const struct path *dir,
				      struct dentry *dentry)
{
	long len = get_path(dir, s, KFUNC_OR_HELPER);
	__u32 end;

	if (len <= 1) {
		return 0;
	}

	end = len - 1;
	if (end == 1) {
		end = 0;
	}
	if (end >= PATH_MAX) {
		return 0;
	}
	s->path[end] = '/';
	len = bpf_probe_read_kernel_str(&s->path[end + 1], NAME_SIZE,
					BPF_CORE_READ(dentry, d_name.name));
	if (len <= 0 || len > NAME_SIZE) {
		return 0;
	}
	// In place of the NUL, so that this matches the rule for what is inside.
	s->path[end + len] = '/';
	s->path[end + len + 1] = 0;

	return allowed_ops(s, end + len + 2);
}

// Moving something must not allow more than before.
static __always_inline int check_move(struct scratch *s, const struct path *from_dir,
				      struct dentry *from, const struct path *to_dir,
				      struct dentry *to)
{
	__u32 old_ops = entry_ops(s, from_dir, from);
	__u32 new_ops = entry_ops(s, to_dir, to);
	__u32 gained = new_ops & ~old_ops & OP_READ;

	if (gained) {
		return violation(gained, s->path, NULL);
	}

	if ((BPF_CORE_READ(from, d_inode, i_mode) & S_IFMT) != S_IFDIR) {
		return 0;
	}

	old_ops = ops_inside(s, from_dir, from);
	new_ops = ops_inside(s, to_dir, to);
	gained = new_ops & ~old_ops & (OP_READ | OP_WRITE | OP_EXEC);
	// The program could write its own programs there anyway.
	if (new_ops & OP_WRITE) {
		gained &= ~OP_EXEC;
	}

	return gained ? violation(gained, s->path, NULL) : 0;
}

static __always_inline int entry_violation(struct scratch *s)
{
	return violation(config.on_violation == RECORD ? OP_WRITE | OP_ENTRY : OP_WRITE, s->path,
			 NULL);
}

static __always_inline int check_entry_from(const struct path *dir, struct dentry *dentry,
					    enum source source)
{
	struct scratch *s = get_scratch();

	if (!s) {
		return violation(OP_WRITE, NULL, NULL);
	}

	return entry_ops_from(s, dir, dentry, source) & OP_WRITE ? 0 : entry_violation(s);
}

static __always_inline int check_entry(const struct path *dir, struct dentry *dentry)
{
	return check_entry_from(dir, dentry, KFUNC_OR_HELPER);
}

// Outside of the container, such a file would run as its owner, which can be a
// user of the host. In here it has no use, because of no_new_privs. Goes after
// a check that leaves the path in the scratch memory.
static __always_inline int check_setid(unsigned short mode)
{
	struct scratch *s;

	if (!(mode & S_SETID)) {
		return 0;
	}

	s = get_scratch();

	return violation(OP_SETID, s ? s->path : NULL, NULL);
}

static __always_inline int check_open(struct file *file, bool early)
{
	__u32 need = 0;

	if (!contained()) {
		return 0;
	}

	if (file->f_flags & EXEC_OPEN) {
		// The program itself, a script's interpreter or the dynamic linker.
		need = OP_EXEC;
	} else {
		if (file->f_mode & FMODE_READ) {
			need |= OP_READ;
		}
		if (file->f_mode & FMODE_WRITE) {
			need |= OP_WRITE;
		}
		// Empties the file, even if it is only opened for reading.
		if (file->f_flags & O_TRUNC) {
			need |= OP_WRITE;
		}
	}

	return check_path_in(&file->f_path, need, early);
}

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file)
{
	return check_open(file, false);
}

SEC("lsm/path_truncate")
int BPF_PROG(path_truncate, const struct path *path)
{
	return contained() ? check_path(path, OP_WRITE) : 0;
}

SEC("lsm/path_chmod")
int BPF_PROG(path_chmod, const struct path *path, unsigned short mode)
{
	int verdict;

	if (!contained()) {
		return 0;
	}

	verdict = check_path(path, OP_WRITE);
	// On directories, setgid only decides about the group of new files.
	if (verdict || (BPF_CORE_READ(path, dentry, d_inode, i_mode) & S_IFMT) == S_IFDIR) {
		return verdict;
	}

	return check_setid(mode);
}

SEC("lsm/path_chown")
int BPF_PROG(path_chown, const struct path *path)
{
	return contained() ? check_path(path, OP_WRITE) : 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink, const struct path *dir, struct dentry *dentry)
{
	return contained() ? check_entry(dir, dentry) : 0;
}

SEC("lsm/path_rmdir")
int BPF_PROG(path_rmdir, const struct path *dir, struct dentry *dentry)
{
	return contained() ? check_entry(dir, dentry) : 0;
}

SEC("lsm/path_mkdir")
int BPF_PROG(path_mkdir, const struct path *dir, struct dentry *dentry)
{
	return contained() ? check_entry(dir, dentry) : 0;
}

SEC("lsm/path_mknod")
int BPF_PROG(path_mknod, const struct path *dir, struct dentry *dentry, unsigned short mode)
{
	int verdict;

	if (!contained()) {
		return 0;
	}

	// Nothing can be created in /proc. The kernel asks anyway when a program
	// opens /dev/stderr with O_CREAT, before it sees that the file exists.
	if (BPF_CORE_READ(dir, dentry, d_sb, s_magic) == PROC_SUPER_MAGIC) {
		return 0;
	}

	verdict = check_entry_from(dir, dentry, KFUNC_OR_WALK);

	return verdict ? verdict : check_setid(mode);
}

SEC("lsm/path_symlink")
int BPF_PROG(path_symlink, const struct path *dir, struct dentry *dentry)
{
	return contained() ? check_entry(dir, dentry) : 0;
}

// A hard link gives a file a second path with different rules. The kernel does
// not tell us the first path here, so links are never allowed.
SEC("lsm/path_link")
int BPF_PROG(path_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	struct scratch *s;

	if (!contained()) {
		return 0;
	}

	s = get_scratch();
	if (s) {
		entry_ops(s, new_dir, new_dentry);
	}

	return violation(OP_LINK, s ? s->path : NULL, NULL);
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	struct scratch *s;
	__u32 old_ops, new_ops;
	int verdict;

	if (!contained()) {
		return 0;
	}

	s = get_scratch();
	if (!s) {
		return violation(OP_WRITE, NULL, NULL);
	}

	old_ops = entry_ops(s, old_dir, old_dentry);
	// A violation can still be allowed, so go on to the new path then.
	if (!(old_ops & OP_WRITE) || old_ops & OP_PINNED) {
		verdict = entry_violation(s);
		if (verdict) {
			return verdict;
		}
	}

	new_ops = entry_ops(s, new_dir, new_dentry);
	// An exchange also moves whatever is at the new path.
	if (!(new_ops & OP_WRITE) || new_ops & OP_PINNED) {
		verdict = entry_violation(s);
		if (verdict) {
			return verdict;
		}
	}

	verdict = check_move(s, old_dir, old_dentry, new_dir, new_dentry);
	if (verdict || !(flags & RENAME_EXCHANGE)) {
		return verdict;
	}

	// The kernel only calls this once for both directions.
	return check_move(s, new_dir, new_dentry, old_dir, old_dentry);
}

// ---- Memory ----------------------------------------------------------------
// Code that an attacker brings along has to be written before it can run.

// Mapping a file as code is another way to run it: the dynamic loader starts
// any program that it can read like this. So it needs an exec rule as well.
static __always_inline int check_mapped_file(struct file *file)
{
	struct scratch *s;
	bool is_gone;
	__u32 ops;
	long len;

	// It could still be written to while it runs.
	if (BPF_CORE_READ(file, f_mode) & FMODE_WRITE && !config.allow_write_exec) {
		return violation(OP_MEMORY, NULL, NULL);
	}

	s = get_scratch();
	if (!s) {
		return violation(OP_EXEC, NULL, NULL);
	}

	len = get_path(&file->f_path, s, KFUNC_OR_HELPER);
	if (len <= 0) {
		return violation(OP_EXEC, NULL, NULL);
	}

	ops = allowed_ops_for(&file->f_path, s, len);
	if (ops & OP_EXEC) {
		return 0;
	}

	// Deleted, or only in memory. The path does not tell who can write to it.
	is_gone = !BPF_CORE_READ(file, f_path.dentry, d_inode, i_nlink);
	// What the program can write to is as good as writable memory, even if it is
	// mapped from a descriptor that is only for reading.
	if (is_gone || ops & OP_WRITE) {
		return config.allow_write_exec ? 0 : violation(OP_MEMORY, s->path, NULL);
	}

	// There are no rules yet, so whether it can write to this is not known.
	if (config.on_violation == RECORD &&
	    !(BPF_CORE_READ(file, f_path.mnt, mnt_flags) & MNT_READONLY)) {
		return violation(OP_MAPPED, s->path, NULL);
	}

	return violation(OP_EXEC, s->path, NULL);
}

SEC("lsm/mmap_file")
int BPF_PROG(mmap_file, struct file *file, unsigned long asked, unsigned long prot)
{
	if (!(prot & PROT_EXEC) || !contained()) {
		return 0;
	}

	if (prot & PROT_WRITE && !config.allow_write_exec) {
		return violation(OP_MEMORY, NULL, NULL);
	}

	return file ? check_mapped_file(file) : 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(file_mprotect, struct vm_area_struct *area, unsigned long asked, unsigned long prot)
{
	if (!(prot & PROT_EXEC) || config.allow_write_exec || !contained()) {
		return 0;
	}

	// What is not executable yet may have been written to earlier.
	if (prot & PROT_WRITE || !(area->vm_flags & VM_EXEC)) {
		return violation(OP_MEMORY, NULL, NULL);
	}

	return 0;
}

// ---- Network ---------------------------------------------------------------

// Remote ends that contacted a port the container may bind, and so may get
// replies.
struct flow {
	__u16 family;
	__u8 protocol;
	__u8 unused;
	__u16 local_port;
	__u16 remote_port;
	__u8 remote[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct flow);
	__type(value, __u32);
} flows SEC(".maps");

static __always_inline int check_address(struct addr_key *key)
{
	__u16 port = key->port;

	key->prefixlen = (sizeof(*key) - sizeof(key->prefixlen) - sizeof(key->unused)) * 8;
	if (bpf_map_lookup_elem(&addresses, key)) {
		return 0;
	}

	key->port = 0;
	if (bpf_map_lookup_elem(&addresses, key)) {
		return 0;
	}

	key->port = port;

	return violation(key->op, NULL, key);
}

// IPv4 written as IPv6 (::ffff:1.2.3.4) reaches IPv4 hosts, so it has to
// follow the IPv4 rules.
static __always_inline void normalize(struct addr_key *key)
{
	__u32 words[4];

	__builtin_memcpy(words, key->addr, sizeof(words));
	if (key->family == AF_INET6 && !words[0] && !words[1] && words[2] == bpf_htonl(0xffff)) {
		key->family = AF_INET;
		words[0] = words[3];
		words[2] = 0;
		words[3] = 0;
		__builtin_memcpy(key->addr, words, sizeof(words));
	}
}

// Whether this goes to a client, from the port that it contacted. Only for UDP:
// answers over TCP use the connection that the client made.
static __always_inline bool is_answer(struct socket *sock, const struct addr_key *to)
{
	struct flow flow = {
		.family = to->family,
		.protocol = IPPROTO_UDP,
		.local_port = BPF_CORE_READ(sock, sk, __sk_common.skc_num),
		.remote_port = to->port,
	};

	if (BPF_CORE_READ(sock, sk, sk_protocol) != IPPROTO_UDP) {
		return false;
	}

	__builtin_memcpy(flow.remote, to->addr, sizeof(flow.remote));

	return bpf_map_lookup_elem(&flows, &flow);
}

static __always_inline int check_sockaddr(struct socket *sock, const void *address, int len,
					  __u16 op)
{
	struct addr_key key = { .op = op };
	__u8 raw[SIN6_LEN] = {};
	__u16 family, port;

	if (len < (int)sizeof(family)) {
		return -EINVAL;
	}

	if (bpf_probe_read_kernel(raw, len < SIN6_LEN ? SIN_LEN : SIN6_LEN, address)) {
		return -EPERM;
	}

	__builtin_memcpy(&family, raw, sizeof(family));
	__builtin_memcpy(&port, raw + 2, sizeof(port));
	key.port = bpf_ntohs(port);

	if (family == AF_INET6) {
		if (len < SIN6_LEN) {
			return -EINVAL;
		}

		key.family = AF_INET6;
		__builtin_memcpy(key.addr, raw + 8, 16);
	} else if (family == AF_INET || family == AF_UNSPEC) {
		// The kernel treats AF_UNSPEC as AF_INET in bind and UDP sends.
		if (len < SIN_LEN) {
			return -EINVAL;
		}

		key.family = AF_INET;
		__builtin_memcpy(key.addr, raw + 4, 4);
	} else {
		return -EINVAL;
	}

	normalize(&key);
	if (op == OP_CONNECT && is_answer(sock, &key)) {
		return 0;
	}

	return check_address(&key);
}

static __always_inline bool is_inet(struct socket *sock)
{
	__u16 family = BPF_CORE_READ(sock, sk, __sk_common.skc_family);

	return family == AF_INET || family == AF_INET6;
}

static __always_inline bool has_rule(__u16 op, __u16 family, __u16 port, const __u8 *addr)
{
	struct addr_key key = { .op = op, .family = family, .port = port };

	key.prefixlen = (sizeof(key) - sizeof(key.prefixlen) - sizeof(key.unused)) * 8;
	if (addr) {
		__builtin_memcpy(key.addr, addr, sizeof(key.addr));
	}

	return bpf_map_lookup_elem(&addresses, &key);
}

SEC("lsm/socket_create")
int BPF_PROG(socket_create, int family, int type, int protocol, int kern)
{
	struct addr_key key = { .family = family };
	bool supported;

	if (kern || !contained()) {
		return 0;
	}

	if (family == AF_UNIX) {
		return 0; // checked when it connects
	}

	// TCP and MPTCP; UDP and ICMP echo. Others have ways to connect that the
	// hooks below do not see.
	supported = (family == AF_INET || family == AF_INET6) &&
		    ((type == SOCK_STREAM && (protocol == 0 || protocol == 6 || protocol == 262)) ||
		     (type == SOCK_DGRAM &&
		      (protocol == 0 || protocol == 17 || protocol == 1 || protocol == 58)));
	if (supported && has_rule(OP_SOCKET, 0, 0, NULL)) {
		return 0;
	}

	key.port = supported; // tells a dry run whether a rule could allow it

	return violation(OP_SOCKET, NULL, &key);
}

SEC("lsm/socket_connect")
int BPF_PROG(socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	__u16 family = 0;

	if (!contained() || !is_inet(sock)) {
		return 0;
	}

	bpf_probe_read_kernel(&family, sizeof(family), address);
	if (addrlen >= (int)sizeof(family) && family == AF_UNSPEC) {
		return 0; // disconnects
	}

	return check_sockaddr(sock, address, addrlen, OP_CONNECT);
}

SEC("lsm/socket_bind")
int BPF_PROG(socket_bind, struct socket *sock, struct sockaddr *address, int addrlen)
{
	if (!contained() || !is_inet(sock)) {
		return 0;
	}

	return check_sockaddr(sock, address, addrlen, OP_BIND);
}

// Listening without bind picks a port by itself, so check the actual address.
SEC("lsm/socket_listen")
int BPF_PROG(socket_listen, struct socket *sock, int backlog)
{
	struct addr_key key = { .op = OP_BIND };
	struct sock *sk;

	if (!contained() || !is_inet(sock)) {
		return 0;
	}

	sk = sock->sk;
	if (!sk) {
		return -EINVAL;
	}

	key.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	key.port = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (key.family == AF_INET6) {
		BPF_CORE_READ_INTO(&key.addr, sk, __sk_common.skc_v6_rcv_saddr);
	} else {
		BPF_CORE_READ_INTO((__be32 *)key.addr, sk, __sk_common.skc_rcv_saddr);
	}
	normalize(&key);

	return check_address(&key);
}

// Covers sendto on UDP, and TCP fast open, which connects without connect().
SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)
{
	void *name;

	if (!contained() || !is_inet(sock)) {
		return 0;
	}

	name = msg->msg_name;

	return name ? check_sockaddr(sock, name, msg->msg_namelen, OP_CONNECT) : 0;
}

// The host's network namespace is shared, and with it the host's abstract
// sockets. Only allow sockets that were created in this container.
static __always_inline int check_unix(struct sock *other)
{
	if (config.allow_host_unix ||
	    BPF_CORE_READ(other, sk_cgrp_data.cgroup, kn, id) == config.cgroup_id) {
		return 0;
	}

	return violation(OP_UNIX, NULL, NULL);
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(unix_stream_connect, struct sock *sock, struct sock *other)
{
	return contained() ? check_unix(other) : 0;
}

SEC("lsm/unix_may_send")
int BPF_PROG(unix_may_send, struct socket *sock, struct socket *other)
{
	return contained() ? check_unix(BPF_CORE_READ(other, sk)) : 0;
}

// ---- Before Landlock --------------------------------------------------------
// Landlock usually comes before eBPF, and what it refuses never gets to the
// programs above. It would then not be logged, and on_violation would not
// apply. These run before both. They do not replace the programs above, as the
// kernel can skip them if they interrupt themselves.
//
// Never loaded when on_violation is LOG or RECORD, as Landlock is not used
// then. So a violation here ends the chain, and is only logged once.

SEC("fmod_ret/security_file_open")
int BPF_PROG(early_file_open, struct file *file)
{
	return check_open(file, true);
}

SEC("fmod_ret/security_path_truncate")
int BPF_PROG(early_path_truncate, const struct path *path)
{
	return contained() ? check_path_in(path, OP_WRITE, true) : 0;
}

SEC("fmod_ret/security_unix_stream_connect")
int BPF_PROG(early_unix_connect, struct sock *sock, struct sock *other)
{
	return contained() ? check_unix(other) : 0;
}

SEC("fmod_ret/security_unix_may_send")
int BPF_PROG(early_unix_send, struct socket *sock, struct socket *other)
{
	return contained() ? check_unix(BPF_CORE_READ(other, sk)) : 0;
}

// ---- Egress firewall --------------------------------------------------------
// Attached to the container's cgroup, so it sees the packets of every socket
// that was created in it. Unlike the hooks above, it does not depend on how a
// program came to send something.

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_ICMPV6 58
#define LOOPBACK_IFINDEX 1

struct packet {
	__u16 family;
	__u8 protocol;
	__u16 source_port;
	__u16 dest_port;
	__u8 source[16];
	__u8 dest[16];
};

// Returns false for anything whose real destination may not be what it seems.
static __always_inline bool parse(struct __sk_buff *skb, struct packet *packet)
{
	__u8 header[40];
	__be16 ports[2];
	__u32 offset;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		if (bpf_skb_load_bytes(skb, 0, header, 20)) {
			return false;
		}

		// IP options can hold another destination (source routing).
		if ((header[0] & 0x0f) != 5) {
			return false;
		}

		// Later fragments have no ports.
		if ((header[6] & 0x1f) || header[7]) {
			return false;
		}

		packet->family = AF_INET;
		packet->protocol = header[9];
		__builtin_memcpy(packet->source, header + 12, 4);
		__builtin_memcpy(packet->dest, header + 16, 4);
		offset = 20;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		if (bpf_skb_load_bytes(skb, 0, header, 40)) {
			return false;
		}

		// Extension headers, which can also reroute, fail the check below.
		packet->family = AF_INET6;
		packet->protocol = header[6];
		__builtin_memcpy(packet->source, header + 8, 16);
		__builtin_memcpy(packet->dest, header + 24, 16);
		offset = 40;
	} else {
		return false;
	}

	if (packet->protocol == IPPROTO_TCP || packet->protocol == IPPROTO_UDP) {
		if (bpf_skb_load_bytes(skb, offset, ports, sizeof(ports))) {
			return false;
		}

		packet->source_port = bpf_ntohs(ports[0]);
		packet->dest_port = bpf_ntohs(ports[1]);

		return true;
	}

	return packet->protocol == IPPROTO_ICMP || packet->protocol == IPPROTO_ICMPV6;
}

static __always_inline bool may_bind(const struct packet *p)
{
	__u16 port = p->dest_port;

	return has_rule(OP_BIND, p->family, port, p->dest) ||
	       has_rule(OP_BIND, p->family, 0, p->dest) ||
	       // Rules for listening on every address.
	       has_rule(OP_BIND, p->family, port, NULL) || has_rule(OP_BIND, p->family, 0, NULL) ||
	       // IPv6 sockets can accept IPv4 as well.
	       has_rule(OP_BIND, AF_INET6, port, NULL) || has_rule(OP_BIND, AF_INET6, 0, NULL);
}

static __always_inline int egress_violation(const struct packet *packet, bool parsed)
{
	// This can run in the middle of another task, so there is no point in
	// asking which program it was.
	struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);

	if (event) {
		__builtin_memset(event, 0, sizeof(*event));
		event->access.op = OP_EGRESS;
		event->access.family = packet->family;
		event->access.port = packet->dest_port;
		__builtin_memcpy(event->access.addr, packet->dest, sizeof(packet->dest));
		if (!parsed) {
			__builtin_memcpy(event->access.path, "unusual", 8);
		} else if (packet->protocol == IPPROTO_TCP) {
			__builtin_memcpy(event->access.path, "tcp", 4);
		} else if (packet->protocol == IPPROTO_UDP) {
			__builtin_memcpy(event->access.path, "udp", 4);
		} else {
			__builtin_memcpy(event->access.path, "icmp", 5);
		}
		bpf_ringbuf_submit(event, 0);
	} else {
		__sync_fetch_and_add(&state.lost_events, 1);
	}

	return config.on_violation == LOG;
}

SEC("cgroup_skb/ingress")
int firewall_ingress(struct __sk_buff *skb)
{
	struct packet p = {};
	struct flow flow = {};
	__u32 one = 1;

	if (!parse(skb, &p) || !p.dest_port) {
		return 1;
	}

	flow.family = p.family;
	flow.protocol = p.protocol;
	flow.local_port = p.dest_port;
	flow.remote_port = p.source_port;
	__builtin_memcpy(flow.remote, p.source, sizeof(flow.remote));
	// A dry run has no rules yet. What the program contacted first is recorded
	// before the answer arrives here.
	if (!bpf_map_lookup_elem(&flows, &flow) &&
	    (config.on_violation == RECORD || may_bind(&p))) {
		bpf_map_update_elem(&flows, &flow, &one, BPF_ANY);
	}

	return 1;
}

SEC("cgroup_skb/egress")
int firewall_egress(struct __sk_buff *skb)
{
	struct packet p = {};
	struct flow flow = {};

	if (!state.active || config.on_violation == RECORD) {
		return 1;
	}

	// The container's own loopback leads nowhere else.
	if (config.own_network && skb->ifindex == LOOPBACK_IFINDEX) {
		return 1;
	}

	if (!parse(skb, &p)) {
		return egress_violation(&p, false);
	}

	if (has_rule(EGRESS_DENY, p.family, 0, p.dest)) {
		return egress_violation(&p, true);
	}

	flow.family = p.family;
	flow.protocol = p.protocol;
	flow.local_port = p.source_port;
	flow.remote_port = p.dest_port;
	__builtin_memcpy(flow.remote, p.dest, sizeof(flow.remote));
	if (bpf_map_lookup_elem(&flows, &flow)) {
		return 1;
	}

	if (has_rule(EGRESS_ALLOW | p.protocol, p.family, p.dest_port, p.dest) ||
	    has_rule(EGRESS_ALLOW | p.protocol, p.family, 0, p.dest) ||
	    has_rule(EGRESS_ALLOW, p.family, p.dest_port, p.dest) ||
	    has_rule(EGRESS_ALLOW, p.family, 0, p.dest)) {
		return 1;
	}

	return egress_violation(&p, true);
}

// ---- seccomp log -------------------------------------------------------------

// The kernel calls this function for every syscall a filter refuses or logs.
SEC("fentry/audit_seccomp")
int BPF_PROG(seccomp_violation, unsigned long number, long signal, int code)
{
	struct event *event;

	if (!contained()) {
		return 0;
	}

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event) {
		__sync_fetch_and_add(&state.lost_events, 1);

		return 0;
	}

	__builtin_memset(event, 0, sizeof(*event));
	event->pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(event->comm, sizeof(event->comm));
	event->access.op = OP_SYSCALL;
	event->access.port = signal; // 0 if the program lives on
	*(__u32 *)event->access.addr = number;
#ifdef __TARGET_ARCH_x86
	if (bpf_get_current_task_btf()->thread_info.status & 2) { // TS_COMPAT
		event->access.family = 1;
	}
#endif
	bpf_ringbuf_submit(event, 0);

	return 0;
}

// ---- Dry runs ---------------------------------------------------------------
// These two are only loaded for a dry run, as the first runs on every syscall
// of the whole host.

SEC("tp_btf/sys_enter")
int BPF_PROG(record_syscall, struct pt_regs *regs, long id)
{
	__u32 one = 1, number = id;

	// Leave out what sietch itself does in the container.
	if (!contained() || !state.started || bpf_get_current_pid_tgid() >> 32 == config.init_pid) {
		return 0;
	}

	if (id == -1) {
		return 0; // skipped by a tracer
	}
#ifdef __TARGET_ARCH_x86
	if (bpf_get_current_task_btf()->thread_info.status & 2) { // TS_COMPAT
		number = MAX_SYSCALLS;
	}
#endif
	if (number >= MAX_SYSCALLS) {
		state.foreign_abi = 1;
	} else {
		bpf_map_update_elem(&syscalls, &number, &one, BPF_ANY);
	}

	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(record_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm)
{
	if (contained()) {
		state.started = 1;
	}

	return 0;
}
