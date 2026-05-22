#ifndef LINUX_SYSCALL_H
#define LINUX_SYSCALL_H

#include <stdint.h>
#include <stddef.h>

/* x86_64 syscall numbers */
#define SYS_read           0
#define SYS_write          1
#define SYS_open           2
#define SYS_close          3
#define SYS_poll           7
#define SYS_mmap           9
#define SYS_munmap         11
#define SYS_socket         41
#define SYS_connect        42
#define SYS_sendto         44
#define SYS_recvfrom       45
#define SYS_setsockopt     54
#define SYS_nanosleep      35
#define SYS_getpid         39
#define SYS_uname          63
#define SYS_getuid         102
#define SYS_clock_gettime  228
#define SYS_pipe           22
#define SYS_dup2           33
#define SYS_fork           57
#define SYS_execve         59
#define SYS_exit           60
#define SYS_exit_group     231
#define SYS_wait4          61
#define SYS_getcwd         79
#define SYS_getrandom      318

/* open() flags */
#define O_RDONLY  0
#define O_WRONLY  1
#define O_RDWR    2
#define O_CLOEXEC 02000000

/* Socket constants */
#define AF_UNIX    1
#define AF_INET    2
#define SOCK_STREAM 1
#define SOCK_RAW    3
#define SOCK_DGRAM  2
#define IPPROTO_ICMP 1
#define SOL_SOCKET  1
#define SO_RCVTIMEO 20
#define SO_SNDTIMEO 21

/* mmap constants */
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20

/* poll constants */
#define POLLIN  0x0001

/* clock constants */
#define CLOCK_REALTIME 0

/* getrandom flags */
#define GRND_NONBLOCK 0x0001

/* Minimal network structures */
struct sockaddr_un {
    uint16_t sun_family;
    char     sun_path[108];
};

struct sockaddr_in {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

struct pollfd {
    int   fd;
    short events;
    short revents;
};

struct timespec {
    long tv_sec;
    long tv_nsec;
};

struct timeval {
    long tv_sec;
    long tv_usec;
};

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

/* Raw syscall interface */
long sc_syscall0(long nr);
long sc_syscall1(long nr, long a1);
long sc_syscall2(long nr, long a1, long a2);
long sc_syscall3(long nr, long a1, long a2, long a3);
long sc_syscall4(long nr, long a1, long a2, long a3, long a4);
long sc_syscall5(long nr, long a1, long a2, long a3, long a4, long a5);
long sc_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6);

/* Convenience wrappers */
int    sys_open(const char *pathname, int flags, int mode);
int    sys_socket(int domain, int type, int protocol);
int    sys_connect(int fd, const void *addr, uint32_t addrlen);
long   sys_sendto(int fd, const void *buf, size_t len, int flags,
                  const void *dest_addr, uint32_t addrlen);
long   sys_recvfrom(int fd, void *buf, size_t len, int flags,
                    void *src_addr, uint32_t *addrlen);
int    sys_setsockopt(int fd, int level, int optname, const void *optval, uint32_t optlen);
long   sys_read(int fd, void *buf, size_t count);
long   sys_write(int fd, const void *buf, size_t count);
int    sys_close(int fd);
int    sys_poll(struct pollfd *fds, int nfds, int timeout_ms);
void  *sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset);
int    sys_munmap(void *addr, size_t length);
int    sys_nanosleep(const struct timespec *req, struct timespec *rem);
int    sys_clock_gettime(int clockid, struct timespec *tp);
long   sys_getrandom(void *buf, size_t buflen, unsigned int flags);
long   sys_getcwd(char *buf, size_t size);
int    sys_getpid(void);
int    sys_getuid(void);
int    sys_uname(struct utsname *buf);

/* Process execution */
int    sys_pipe(int pipefd[2]);
int    sys_dup2(int oldfd, int newfd);
int    sys_fork(void);
int    sys_execve(const char *pathname, char *const argv[], char *const envp[]);
void   sys_exit(int status) __attribute__((noreturn));
int    sys_wait4(int pid, int *status, int options, void *rusage);

/* Utility */
void   sys_sleep_ms(uint32_t ms);
void   sys_random_bytes(uint8_t *buf, uint32_t len);
uint32_t sys_parse_ipv4(const char *ip_str);

#endif /* LINUX_SYSCALL_H */
