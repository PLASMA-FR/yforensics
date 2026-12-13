"""Constrain a single Linux worker before it reads any evidence."""

import ctypes as c
import errno
import platform
import resource


def restrict():
    if platform.machine() not in ("x86_64", "aarch64"):
        raise RuntimeError("Unsupported sandbox architecture")
    for kind, limit in [
        (resource.RLIMIT_CPU, 12),
        (resource.RLIMIT_AS, 768 << 20),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 64),
    ]:
        resource.setrlimit(kind, (limit, limit))
    libc = c.CDLL(None, use_errno=True)
    sec = c.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = c.c_void_p
    sec.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    sec.seccomp_load.argtypes = [c.c_void_p]
    ctx = sec.seccomp_init(0x50000 | errno.EPERM)
    if not ctx or libc.prctl(38, 1, 0, 0, 0):
        raise RuntimeError("Cannot set no_new_privs")
    # No open/openat, filesystem mutation, network, process creation or exec.
    allowed = """read readv pread64 write writev close lseek fstat newfstatat
    brk mmap mremap munmap madvise mprotect getpid gettid getuid geteuid
    getrandom clock_gettime gettimeofday time futex sched_yield getrusage
    rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack exit exit_group"""
    for name in allowed.split():
        nr = sec.seccomp_syscall_resolve_name(name.encode())
        if nr >= 0 and sec.seccomp_rule_add(ctx, 0x7FFF0000, nr, 0) != 0:
            raise RuntimeError("seccomp rule failed")
    if sec.seccomp_load(ctx):
        raise RuntimeError("Sandbox setup failure")
