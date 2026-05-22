#ifndef BSD_SYSCALL_H
#define BSD_SYSCALL_H

#include <stdint.h>
#include <stddef.h>

/* FreeBSD x86_64 syscall numbers */
#define SYS_exit           1
#define SYS_read           3
#define SYS_write          4
#define SYS_close          6
#define SYS_getpid         20
#define SYS_getuid         24
#define SYS_recvfrom       29
#define SYS_munmap         73
#define SYS_socket         97
#define SYS_connect        98
#define SYS_setsockopt     105
#define SYS_sendto         133
#define SYS___sysctl       202
#define SYS_poll           209
#define SYS_clock_gettime  232
#define SYS_nanosleep      240
#define SYS_mmap           477
#define SYS_getrandom      563

/* Socket constants */
#define AF_UNIX    1
#define AF_INET    2
#define SOCK_STREAM 1
#define SOCK_RAW    3
#define SOCK_DGRAM  2
#define IPPROTO_ICMP 1
#define SOL_SOCKET  0xFFFF
#define SO_RCVTIMEO 0x1006
#define SO_SNDTIMEO 0x1005

/* mmap constants */
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define MAP_PRIVATE   0x0002
#define MAP_ANONYMOUS 0x1000

/* poll constants */
#define POLLIN  0x0001

/* clock constants */
#define CLOCK_REALTIME 0

/* getrandom flags */
#define GRND_NONBLOCK 0x0001

/* sysctl MIB values */
#define CTL_KERN       1
#define KERN_HOSTNAME  10

/*
 * BSD sockaddr structures have a leading length byte and 1-byte family,
 * unlike Linux which uses a 2-byte family.
 */
struct sockaddr_un {
    uint8_t  sun_len;
    uint8_t  sun_family;
    char     sun_path[104];
};

struct sockaddr_in {
    uint8_t  sin_len;
    uint8_t  sin_family;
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

/* Raw syscall interface (same ABI as Linux on x86_64) */
long sc_syscall0(long nr);
long sc_syscall1(long nr, long a1);
long sc_syscall2(long nr, long a1, long a2);
long sc_syscall3(long nr, long a1, long a2, long a3);
long sc_syscall4(long nr, long a1, long a2, long a3, long a4);
long sc_syscall5(long nr, long a1, long a2, long a3, long a4, long a5);
long sc_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6);

/* Convenience wrappers */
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
int    sys_getpid(void);
int    sys_getuid(void);
int    sys_sysctl(const int *name, unsigned int namelen, void *oldp,
                  size_t *oldlenp, const void *newp, size_t newlen);

/* Utility */
void     sys_sleep_ms(uint32_t ms);
void     sys_random_bytes(uint8_t *buf, uint32_t len);
uint32_t sys_parse_ipv4(const char *ip_str);
void     sys_gethostname(char *buf, size_t buflen);

#endif /* BSD_SYSCALL_H */
