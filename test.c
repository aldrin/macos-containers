/*
 * Kernel smoke test for Apple container VMs.
 * Validates that key subsystems are present and functional.
 * Build: gcc -static -o test test.c
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/landlock.h>
#include <linux/vm_sockets.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/* state: 1 = ok, 2 = supported but restricted by policy, 0 = FAIL */
static void check(const char *name, int state)
{
	const char *label = state == 1 ? "ok" :
			    state == 2 ? "restricted" : "FAIL";
	printf("  %-40s %s\n", name, label);
	if (state == 0)
		failures++;
}

static int file_readable(const char *path)
{
	return access(path, R_OK) == 0;
}

static int file_contains(const char *path, const char *needle)
{
	char buf[4096];
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;
	while (fgets(buf, sizeof(buf), f))
		if (strstr(buf, needle)) { fclose(f); return 1; }
	fclose(f);
	return 0;
}

static char *file_line(const char *path)
{
	static char buf[256];
	FILE *f = fopen(path, "r");
	if (!f)
		return NULL;
	if (!fgets(buf, sizeof(buf), f)) { fclose(f); return NULL; }
	fclose(f);
	buf[strcspn(buf, "\n")] = 0;
	return buf;
}

/* ------------------------------------------------------------------ */
/* Landlock                                                           */
/*                                                                    */
/* Creates a sandbox that allows reads from / but no writes anywhere. */
/* Forks a child to enforce the sandbox, then the child tries to      */
/* create a file. If the write is denied, landlock is working.        */
/* We fork because landlock_restrict_self is irreversible.            */
/* ------------------------------------------------------------------ */

static int test_landlock(void)
{
	int abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
			  LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 0)
		return 0;
	printf("  abi version: %d\n", abi);

	struct landlock_ruleset_attr rattr = {
		.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE
				   | LANDLOCK_ACCESS_FS_READ_DIR
				   | LANDLOCK_ACCESS_FS_WRITE_FILE,
	};
	int rs = syscall(SYS_landlock_create_ruleset, &rattr, sizeof(rattr), 0);
	if (rs < 0)
		return 0;

	int root = open("/", O_PATH | O_CLOEXEC);
	struct landlock_path_beneath_attr pattr = {
		.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE
				| LANDLOCK_ACCESS_FS_READ_DIR,
		.parent_fd = root,
	};
	syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &pattr, 0);
	close(root);

	pid_t pid = fork();
	if (pid < 0) { close(rs); return 0; }

	if (pid == 0) {
		/* Required before enforcing landlock. */
		prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
		syscall(SYS_landlock_restrict_self, rs, 0);
		close(rs);

		/* This write should be blocked by landlock. */
		int fd = open("/tmp/landlock-test", O_WRONLY | O_CREAT, 0644);
		if (fd >= 0) { close(fd); unlink("/tmp/landlock-test"); _exit(1); }
		_exit(0);
	}

	close(rs);
	int status;
	waitpid(pid, &status, 0);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* ------------------------------------------------------------------ */
/* BPF                                                                */
/*                                                                    */
/* Loads a two-instruction program (mov r0,0; exit) through the BPF   */
/* verifier. Confirms the bpf() syscall and verifier are functional.  */
/* ------------------------------------------------------------------ */

static int test_bpf(void)
{
	struct bpf_insn prog[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_SOCKET_FILTER,
		.insns     = (unsigned long)prog,
		.insn_cnt  = 2,
		.license   = (unsigned long)"GPL",
	};
	int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	if (fd < 0) {
		/*
		 * The syscall is present but this process lacks CAP_BPF (or
		 * unprivileged_bpf_disabled blocks it). That is a runtime
		 * policy decision, not a missing kernel feature.
		 */
		if (errno == EPERM || errno == EACCES)
			return 2;
		return 0;
	}
	close(fd);
	return 1;
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

int main(void)
{
	struct utsname u;
	uname(&u);
	printf("kernel: %s %s\n\n", u.release, u.machine);

	/*
	 * Boot: the container CLI passes its own kernel command line
	 * including console=hvc0 and lsm=. We verify the basics are
	 * present in /proc/cmdline.
	 */
	char *cmdline = file_line("/proc/cmdline");
	printf("boot:\n");
	if (cmdline) printf("  %s\n", cmdline);
	check("console=hvc0", cmdline && strstr(cmdline, "console=hvc0"));
	check("lsm= present", cmdline && strstr(cmdline, "lsm="));

	/*
	 * Filesystems: these are needed for container image layers and
	 * runtime mounts. overlayfs stacks layers. squashfs holds
	 * compressed images. fuse enables virtiofs host mounts.
	 */
	printf("\nfilesystems:\n");
	check("ext4",      file_contains("/proc/filesystems", "ext4"));
	check("overlayfs", file_contains("/proc/filesystems", "overlay"));
	check("squashfs",  file_contains("/proc/filesystems", "squashfs"));
	check("fuse",      file_contains("/proc/filesystems", "fuse"));
	check("tmpfs",     file_contains("/proc/filesystems", "tmpfs"));

	/*
	 * Cgroups v2: the container runtime uses these controllers to
	 * limit memory, CPU, and process counts per container.
	 */
	printf("\ncgroups:\n");
	check("cgroup2",           file_readable("/sys/fs/cgroup/cgroup.controllers"));
	check("memory controller", file_contains("/sys/fs/cgroup/cgroup.controllers", "memory"));
	check("cpu controller",    file_contains("/sys/fs/cgroup/cgroup.controllers", "cpu"));
	check("pids controller",   file_contains("/sys/fs/cgroup/cgroup.controllers", "pids"));

	/*
	 * LSM stack: the container CLI passes lsm= on the kernel
	 * command line. Check /proc/cmdline for the modules we need.
	 * securityfs may not be mounted so we check cmdline directly.
	 */
	printf("\nsecurity:\n");
	check("landlock", cmdline && strstr(cmdline, "landlock"));
	check("lockdown", cmdline && strstr(cmdline, "lockdown"));
	check("yama",     cmdline && strstr(cmdline, "yama"));

	/*
	 * Namespaces: containers rely on PID and network namespaces
	 * for isolation. These procfs entries confirm the kernel has
	 * namespace support compiled in and active.
	 */
	printf("\nnamespaces:\n");
	check("pid", file_readable("/proc/sys/kernel/ns_last_pid"));
	check("net", file_readable("/proc/sys/net/core/somaxconn"));

	/*
	 * Networking: basic socket creation confirms the TCP/IP stack
	 * is functional inside the VM.
	 */
	printf("\nnetworking:\n");
	int s = socket(AF_INET, SOCK_STREAM, 0);
	check("tcp socket", s >= 0);
	if (s >= 0) close(s);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	check("udp socket", s >= 0);
	if (s >= 0) close(s);

	/*
	 * Virtio: Apple's Virtualization.framework exposes devices over
	 * virtio. vsock provides host-guest communication (used by
	 * vminitd's gRPC channel). The virtio bus confirms PCI
	 * passthrough is working.
	 */
	printf("\nvirtio:\n");
	int vs = socket(AF_VSOCK, SOCK_STREAM, 0);
	check("vsock", vs >= 0 || errno != EAFNOSUPPORT);
	if (vs >= 0) close(vs);
	check("virtio bus", file_readable("/sys/bus/virtio"));

	/*
	 * Landlock: actually enforce a sandbox and confirm it blocks
	 * writes. This goes beyond checking that the module is loaded.
	 */
	printf("\nlandlock:\n");
	check("sandbox blocks writes", test_landlock());

	/*
	 * BPF: load a program through the verifier to confirm the
	 * bpf() syscall works. The BPF LSM hooks into this subsystem
	 * for runtime security policy.
	 */
	printf("\nbpf:\n");
	check("load program", test_bpf());

	printf("\n%s (%d failures)\n",
	       failures ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED",
	       failures);
	return failures ? 1 : 0;
}
