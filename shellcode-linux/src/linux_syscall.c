/*
 * Direct Linux x86_64 syscall wrappers for position-independent shellcode.
 * No libc dependency — all OS interaction via the syscall instruction.
 */

#include "linux_syscall.h"

/* ── Raw syscall interface ──────────────────────────────────────── */

long sc_syscall0(long nr)
{
    long ret;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall1(long nr, long a1)
{
    long ret;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall2(long nr, long a1, long a2)
{
    long ret;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall3(long nr, long a1, long a2, long a3)
{
    long ret;
    register long r10 __asm__("r10") = a3;
    (void)r10;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall4(long nr, long a1, long a2, long a3, long a4)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall5(long nr, long a1, long a2, long a3, long a4, long a5)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory");
    return ret;
}

long sc_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile ("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

/* ── Typed wrappers ─────────────────────────────────────────────── */

int sys_open(const char *pathname, int flags, int mode)
{
    return (int)sc_syscall3(SYS_open, (long)pathname, flags, mode);
}

int sys_socket(int domain, int type, int protocol)
{
    return (int)sc_syscall3(SYS_socket, domain, type, protocol);
}

int sys_connect(int fd, const void *addr, uint32_t addrlen)
{
    return (int)sc_syscall3(SYS_connect, fd, (long)addr, addrlen);
}

long sys_sendto(int fd, const void *buf, size_t len, int flags,
                const void *dest_addr, uint32_t addrlen)
{
    return sc_syscall6(SYS_sendto, fd, (long)buf, len, flags,
                       (long)dest_addr, addrlen);
}

long sys_recvfrom(int fd, void *buf, size_t len, int flags,
                  void *src_addr, uint32_t *addrlen)
{
    return sc_syscall6(SYS_recvfrom, fd, (long)buf, len, flags,
                       (long)src_addr, (long)addrlen);
}

int sys_setsockopt(int fd, int level, int optname, const void *optval, uint32_t optlen)
{
    return (int)sc_syscall5(SYS_setsockopt, fd, level, optname, (long)optval, optlen);
}

long sys_read(int fd, void *buf, size_t count)
{
    return sc_syscall3(SYS_read, fd, (long)buf, count);
}

long sys_write(int fd, const void *buf, size_t count)
{
    return sc_syscall3(SYS_write, fd, (long)buf, count);
}

int sys_close(int fd)
{
    return (int)sc_syscall1(SYS_close, fd);
}

int sys_poll(struct pollfd *fds, int nfds, int timeout_ms)
{
    return (int)sc_syscall3(SYS_poll, (long)fds, nfds, timeout_ms);
}

void *sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset)
{
    return (void *)sc_syscall6(SYS_mmap, (long)addr, length, prot, flags, fd, offset);
}

int sys_munmap(void *addr, size_t length)
{
    return (int)sc_syscall2(SYS_munmap, (long)addr, length);
}

int sys_nanosleep(const struct timespec *req, struct timespec *rem)
{
    return (int)sc_syscall2(SYS_nanosleep, (long)req, (long)rem);
}

int sys_clock_gettime(int clockid, struct timespec *tp)
{
    return (int)sc_syscall2(SYS_clock_gettime, clockid, (long)tp);
}

long sys_getrandom(void *buf, size_t buflen, unsigned int flags)
{
    return sc_syscall3(SYS_getrandom, (long)buf, buflen, flags);
}

long sys_getcwd(char *buf, size_t size)
{
    return sc_syscall2(SYS_getcwd, (long)buf, size);
}

int sys_getpid(void)
{
    return (int)sc_syscall0(SYS_getpid);
}

int sys_getuid(void)
{
    return (int)sc_syscall0(SYS_getuid);
}

int sys_uname(struct utsname *buf)
{
    return (int)sc_syscall1(SYS_uname, (long)buf);
}

/* ── Process execution wrappers ────────────────────────────────── */

int sys_pipe(int pipefd[2])
{
    return (int)sc_syscall1(SYS_pipe, (long)pipefd);
}

int sys_dup2(int oldfd, int newfd)
{
    return (int)sc_syscall2(SYS_dup2, oldfd, newfd);
}

int sys_fork(void)
{
    return (int)sc_syscall0(SYS_fork);
}

int sys_execve(const char *pathname, char *const argv[], char *const envp[])
{
    return (int)sc_syscall3(SYS_execve, (long)pathname, (long)argv, (long)envp);
}

void sys_exit(int status)
{
    sc_syscall1(SYS_exit_group, status);
    __builtin_unreachable();
}

int sys_wait4(int pid, int *status, int options, void *rusage)
{
    return (int)sc_syscall4(SYS_wait4, pid, (long)status, options, (long)rusage);
}

/* ── Utility functions ──────────────────────────────────────────── */

void sys_sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    sys_nanosleep(&ts, 0);
}

void sys_random_bytes(uint8_t *buf, uint32_t len)
{
    while (len > 0) {
        long ret = sys_getrandom(buf, len, 0);
        if (ret > 0) {
            buf += ret;
            len -= (uint32_t)ret;
        } else if (ret == -4) {
            /* EINTR — retry */
            continue;
        } else {
            break;
        }
    }
}

uint32_t sys_parse_ipv4(const char *ip_str)
{
    uint32_t result = 0;
    uint32_t octet = 0;
    int shift = 0;

    for (const char *p = ip_str; ; p++) {
        if (*p >= '0' && *p <= '9') {
            octet = octet * 10 + (*p - '0');
        } else if (*p == '.' || *p == '\0') {
            result |= (octet & 0xFF) << shift;
            shift += 8;
            octet = 0;
            if (*p == '\0') break;
        } else {
            break;
        }
    }
    return result;
}
