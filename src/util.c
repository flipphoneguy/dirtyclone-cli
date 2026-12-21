#define _GNU_SOURCE
#include "dc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int g_verbose = 0;

void dc_warn(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("dc: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void dc_vlog(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    va_start(ap, fmt);
    fputs("dc: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

int dc_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int dc_read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int dc_send_frame(int fd, uint32_t type, const void *data, size_t len) {
    if (len > 1024 * 1024) return -1;
    struct frame_hdr h = { type, (uint32_t)len };
    if (dc_write_all(fd, &h, sizeof(h)) < 0) return -1;
    if (len && dc_write_all(fd, data, len) < 0) return -1;
    return 0;
}

int dc_send_exit(int fd, int32_t status) {
    return dc_send_frame(fd, FR_EXIT, &status, sizeof(status));
}

int dc_send_error(int fd, const char *msg) {
    return dc_send_frame(fd, FR_ERROR, msg, strlen(msg));
}

int dc_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int dc_parse_port(const char *s, int *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 0);
    if (errno || !end || *end != '\0' || v < 1 || v > 65535) return -1;
    *out = (int)v;
    return 0;
}

int dc_trigger_init_reap(void) {
    pid_t child = fork();
    if (child == 0) {
        pid_t grandchild = fork();
        if (grandchild == 0) {
            usleep(150000);
            _exit(0);
        }
        _exit(0);
    }
    if (child > 0) {
        int status;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    }
    return child < 0 ? -1 : 0;
}

int dc_probe_relay(void) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return 0;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, "dfi_init", 8);
    int held = 0;
    if (bind(s, (struct sockaddr *)&addr, 2 + 1 + 8) < 0 &&
        errno == EADDRINUSE)
        held = 1;
    close(s);
    return held;
}

int dc_tcp_connect(int port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        int pr = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 1000);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl);
    return fd;
}

int dc_read_greeting(int fd, char out[5], int timeout_ms) {
    struct pollfd pfd = { fd, POLLIN, 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return -1;
    return dc_read_exact(fd, out, 5);
}

int dc_feed_self_binary(int fd) {
    int src = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (src < 0) return -1;
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(src);
            return -1;
        }
        if (n == 0) break;
        if (dc_write_all(fd, buf, (size_t)n) < 0) {
            close(src);
            return -1;
        }
    }
    close(src);
    return 0;
}

int dc_wait_daemon(int port, int timeout_ms) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int fd = dc_tcp_connect(port, 500);
        if (fd >= 0) {
            char g[5];
            if (dc_read_greeting(fd, g, 500) == 0) {
                if (memcmp(g, "DCD1\n", 5) == 0) {
                    close(fd);
                    return 0;
                }
                if (memcmp(g, "DCL1\n", 5) == 0) {
                    dc_vlog("feeding daemon binary to loader");
                    dc_feed_self_binary(fd);
                    close(fd);
                    usleep(100000);
                    continue;
                }
            }
            close(fd);
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed = (long)(now.tv_sec - start.tv_sec) * 1000L +
                       (long)(now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed >= timeout_ms) return -1;
        usleep(50000);
    }
}

int dc_check_daemon(int port, int wait_ms, int feed_loader) {
    int fd = dc_tcp_connect(port, 500);
    if (fd < 0) return 1;
    char g[5];
    if (dc_read_greeting(fd, g, 500) != 0) {
        close(fd);
        return 2;
    }
    if (memcmp(g, "DCD1\n", 5) == 0) {
        close(fd);
        return 0;
    }
    if (memcmp(g, "DCL1\n", 5) == 0) {
        if (!feed_loader) {
            /* Closing a loader connection without data would install an empty
             * binary, so always feed it. */
        }
        dc_feed_self_binary(fd);
        close(fd);
        if (dc_wait_daemon(port, wait_ms > 0 ? wait_ms : 15000) == 0)
            return 0;
        return 2;
    }
    close(fd);
    return 2;
}

int dc_acquire_boot_lock(void) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, "dc_boot", 7);
    socklen_t len = 2 + 1 + 7;
    for (int i = 0; i < 1800; i++) {
        if (bind(s, (struct sockaddr *)&addr, len) == 0)
            return s;
        if (errno != EADDRINUSE) break;
        usleep(100000);
    }
    close(s);
    return -1;
}

void dc_release_boot_lock(int fd) {
    if (fd >= 0) close(fd);
}
