#define _GNU_SOURCE
#include "dc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

extern char **environ;

static int connect_daemon_fd(int port) {
    for (int i = 0; i < 100; i++) {
        int fd = dc_tcp_connect(port, 500);
        if (fd >= 0) {
            char g[5];
            if (dc_read_greeting(fd, g, 500) == 0) {
                if (memcmp(g, "DCD1\n", 5) == 0)
                    return fd;
                if (memcmp(g, "DCL1\n", 5) == 0) {
                    dc_feed_self_binary(fd);
                    close(fd);
                    usleep(100000);
                    continue;
                }
            }
            close(fd);
        }
        usleep(50000);
    }
    return -1;
}

static int read_frame_alloc(int fd, uint32_t *type, uint8_t **data, size_t *len) {
    struct frame_hdr h;
    if (dc_read_exact(fd, &h, sizeof(h)) < 0) return -1;
    if (h.len > 1024 * 1024) return -1;
    uint8_t *b = malloc(h.len ? h.len : 1);
    if (!b) return -1;
    if (h.len && dc_read_exact(fd, b, h.len) < 0) {
        free(b);
        return -1;
    }
    *type = h.type;
    *data = b;
    *len = h.len;
    return 0;
}

static int wait_status_to_code(int32_t status) {
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

int dc_control(int port, uint32_t mode, const void *data, size_t len,
               uint8_t **reply, size_t *reply_len, int *status) {
    if (reply) { *reply = NULL; *reply_len = 0; }
    if (status) *status = 0;
    int fd = connect_daemon_fd(port);
    if (fd < 0) return -1;
    struct req_hdr h;
    memset(&h, 0, sizeof(h));
    h.magic = REQ_MAGIC;
    h.mode = mode;
    h.cmd_len = (uint32_t)len;
    if (dc_write_all(fd, &h, sizeof(h)) < 0 ||
        (len && dc_write_all(fd, data, len) < 0)) {
        close(fd);
        return -1;
    }
    uint8_t *acc = NULL;
    size_t acc_len = 0;
    int rc = -1;
    for (;;) {
        uint32_t type;
        uint8_t *payload = NULL;
        size_t plen = 0;
        if (read_frame_alloc(fd, &type, &payload, &plen) < 0) break;
        if (type == FR_DATA_OUT) {
            if (reply) {
                uint8_t *na = realloc(acc, acc_len + plen + 1);
                if (!na) { free(payload); break; }
                acc = na;
                memcpy(acc + acc_len, payload, plen);
                acc_len += plen;
                acc[acc_len] = '\0';
            }
            free(payload);
        } else if (type == FR_ERROR) {
            dc_vlog("daemon: %.*s", (int)plen, (char *)payload);
            free(payload);
            rc = -2;
            break;
        } else if (type == FR_EXIT && plen == 4) {
            int32_t st = 0;
            memcpy(&st, payload, 4);
            free(payload);
            if (status) *status = st;
            rc = 0;
            break;
        } else {
            free(payload);
        }
    }
    close(fd);
    if (rc == 0) {
        if (reply) { *reply = acc; *reply_len = acc_len; }
        else free(acc);
    } else {
        free(acc);
    }
    return rc;
}

int dc_store_snapshot(int port, const uint8_t *blob, size_t len) {
    int st = 0;
    return dc_control(port, MODE_STORE_SNAP, blob, len, NULL, NULL, &st) == 0 && st == 0 ? 0 : -1;
}

int dc_get_snapshot(int port, uint8_t **blob, size_t *len) {
    int st = 0;
    int rc = dc_control(port, MODE_GET_SNAP, NULL, 0, blob, len, &st);
    if (rc != 0 || st != 0 || !*blob || *len == 0) {
        free(*blob);
        *blob = NULL;
        *len = 0;
        return -1;
    }
    return 0;
}

int dc_set_oneshot(int port) {
    int st = 0;
    return dc_control(port, MODE_SET_ONESHOT, NULL, 0, NULL, NULL, &st) == 0 && st == 0 ? 0 : -1;
}

int dc_shutdown_daemon(int port) {
    int st = 0;
    return dc_control(port, MODE_SHUTDOWN, NULL, 0, NULL, NULL, &st) == 0 ? 0 : -1;
}

static int report_selinux(int force) {
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (force) dc_warn("SELinux state unknown (cannot read enforce)");
        return -1;
    }
    char c = 0;
    ssize_t n = read(fd, &c, 1);
    close(fd);
    if (n != 1) {
        if (force) dc_warn("SELinux state unknown");
        return -1;
    }
    int permissive = (c == '0');
    if (force) dc_warn("SELinux is %s", permissive ? "permissive" : "enforcing");
    else dc_vlog("SELinux is %s", permissive ? "permissive" : "enforcing");
    return permissive;
}

int dc_bootstrap(int port, int selinux, int oneshot) {
    int lock = dc_acquire_boot_lock();
    if (lock < 0) {
        dc_warn("cannot acquire bootstrap lock");
        return -1;
    }
    int rc = -1;
    dc_state_t st;
    if (dc_detect_state(&st) < 0 || st.kind == STATE_ERROR) {
        dc_warn("%s", st.detail[0] ? st.detail : "cannot inspect libbase");
        goto done;
    }
    if (st.kind == STATE_CORRUPT) {
        dc_warn("%s", st.detail);
        dc_warn("refusing to write a partially patched libbase; reboot first");
        goto done;
    }

    if (st.kind == STATE_PATCHED) {
        dc_vlog("live patch: hook=0x%lx cave=0x%lx port=%u flags=0x%x",
                (long)st.hook_off, (long)st.cave_off, st.port, st.flags);
        if ((uint32_t)port != st.port) {
            dc_warn("live patch uses port %u; rerun with -p %u (port is fixed for this boot)",
                    st.port, st.port);
            goto done;
        }
        int d = dc_check_daemon(port, 20000, 1);
        if (d == 1) {
            if (!dc_probe_relay()) {
                dc_vlog("daemon is not running; triggering init reap");
                if (dc_trigger_init_reap() < 0) {
                    dc_warn("fork failed while triggering init");
                    goto done;
                }
                if (dc_wait_daemon(port, 20000) < 0) {
                    dc_warn("daemon did not start after init reap; reboot if this repeats");
                    goto done;
                }
            } else {
                if (dc_wait_daemon(port, 3000) < 0) {
                    dc_warn("hook is patched and @dfi_init is held, but nothing is listening on port %d; reboot to reset", port);
                    goto done;
                }
            }
        } else if (d != 0) {
            dc_warn("port %d is in use by something that is not the DirtyClone daemon", port);
            goto done;
        }
        if (selinux) report_selinux(0);
    } else {
        int d = dc_check_daemon(port, 1000, 1);
        if (d == 0) {
            dc_vlog("stopping existing daemon before install");
            dc_shutdown_daemon(port);
            int gone = 0;
            for (int i = 0; i < 60; i++) {
                if (dc_check_daemon(port, 100, 0) == 1) { gone = 1; break; }
                usleep(50000);
            }
            if (!gone) {
                dc_warn("existing daemon on port %d did not shut down", port);
                goto done;
            }
        } else if (d == 2) {
            dc_warn("port %d is in use by something else", port);
            goto done;
        }
        dc_vlog("libbase hook is original; installing relay on port %d", port);
        uint8_t *snap = NULL;
        size_t snap_len = 0;
        if (dc_install_patch(&st, port, selinux, &snap, &snap_len) < 0)
            goto done;
        int stored = 0;
        for (int i = 0; i < 3 && !stored; i++) {
            if (dc_store_snapshot(port, snap, snap_len) == 0) {
                stored = 1;
            } else {
                usleep(100000);
                if (dc_check_daemon(port, 2000, 1) != 0) break;
            }
        }
        free(snap);
        if (!stored) {
            dc_warn("patch is live but the restore snapshot could not be saved; --restore will be unavailable");
        }
        if (selinux) report_selinux(1);
        else report_selinux(0);
    }

    if (oneshot) {
        if (dc_set_oneshot(port) < 0) {
            dc_warn("could not enable oneshot mode on the daemon");
            goto done;
        }
    }
    rc = 0;
done:
    dc_release_boot_lock(lock);
    return rc;
}

struct cbuf {
    uint8_t *data;
    size_t len;
    size_t cap;
};

static int cbuf_append(struct cbuf *b, const void *data, size_t len) {
    if (b->len + len > 4 * 1024 * 1024) return -1;
    if (b->len + len > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + len) nc *= 2;
        uint8_t *nd = realloc(b->data, nc);
        if (!nd) return -1;
        b->data = nd;
        b->cap = nc;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

static int cbuf_u32(struct cbuf *b, uint32_t v) {
    return cbuf_append(b, &v, 4);
}

static int cbuf_str(struct cbuf *b, const char *s) {
    uint32_t n = (uint32_t)strlen(s);
    if (cbuf_u32(b, n) < 0) return -1;
    return cbuf_append(b, s, n);
}

static int send_request(int fd, uint32_t mode, uint32_t flags, uint32_t argc,
                        const char *cmd, char **args, const char *cwd,
                        char **env, int env_count, uint32_t rows, uint32_t cols) {
    struct req_hdr h;
    memset(&h, 0, sizeof(h));
    h.magic = REQ_MAGIC;
    h.mode = mode;
    h.flags = flags;
    h.argc = argc;
    h.cmd_len = cmd ? (uint32_t)strlen(cmd) : 0;
    h.cwd_len = cwd ? (uint32_t)strlen(cwd) : 0;
    h.env_count = (uint32_t)env_count;
    h.rows = rows;
    h.cols = cols;

    struct cbuf b = {0};
    if (cbuf_append(&b, &h, sizeof(h)) < 0) return -1;
    if (cmd && h.cmd_len && cbuf_append(&b, cmd, h.cmd_len) < 0) goto fail;
    for (uint32_t i = 0; i < argc; i++) {
        if (cbuf_str(&b, args[i]) < 0) goto fail;
    }
    if (cwd && h.cwd_len && cbuf_append(&b, cwd, h.cwd_len) < 0) goto fail;
    for (int i = 0; i < env_count; i++) {
        if (cbuf_str(&b, env[i]) < 0) goto fail;
    }
    int rc = dc_write_all(fd, b.data, b.len);
    free(b.data);
    return rc;
fail:
    free(b.data);
    return -1;
}

static int run_command_request(int port, uint32_t mode, const char *cmd,
                               char **args, int argc, const char *cwd,
                               char **env, int env_count) {
    int fd = connect_daemon_fd(port);
    if (fd < 0) {
        dc_warn("cannot connect to daemon on port %d", port);
        return 1;
    }
    uint32_t flags = env ? REQ_F_COPY_ENV : 0;
    if (send_request(fd, mode, flags, (uint32_t)argc, cmd, args, cwd,
                     env, env_count, 0, 0) < 0) {
        close(fd);
        dc_warn("failed to send request");
        return 1;
    }
    int ret = 1;
    for (;;) {
        uint32_t type;
        uint8_t *payload = NULL;
        size_t plen = 0;
        if (read_frame_alloc(fd, &type, &payload, &plen) < 0) break;
        if (type == FR_DATA_OUT) {
            if (dc_write_all(STDOUT_FILENO, payload, plen) < 0) {
                free(payload);
                break;
            }
        } else if (type == FR_DATA_ERR) {
            dc_write_all(STDERR_FILENO, payload, plen);
        } else if (type == FR_ERROR) {
            fputs("dc: ", stderr);
            dc_write_all(STDERR_FILENO, payload, plen);
            fputc('\n', stderr);
            free(payload);
            ret = 1;
            goto out;
        } else if (type == FR_EXIT && plen == 4) {
            int32_t st = 0;
            memcpy(&st, payload, 4);
            free(payload);
            ret = wait_status_to_code(st);
            goto out;
        }
        free(payload);
    }
out:
    close(fd);
    return ret;
}

int dc_request_sh(int port, const char *cmd, char **args, int argc,
                  const char *cwd, char **env, int env_count, int verbose) {
    (void)verbose;
    return run_command_request(port, MODE_SH_CMD, cmd, args, argc, cwd, env, env_count);
}

int dc_request_argv(int port, char **argv, int argc, const char *cwd,
                    char **env, int env_count, int verbose) {
    (void)verbose;
    return run_command_request(port, MODE_ARGV, NULL, argv, argc, cwd, env, env_count);
}

static volatile sig_atomic_t g_winch = 0;
static void on_winch(int sig) {
    (void)sig;
    g_winch = 1;
}

int dc_run_interactive(int port, const char *cwd, char **env, int env_count,
                       int verbose) {
    (void)verbose;
    int fd = connect_daemon_fd(port);
    if (fd < 0) {
        dc_warn("cannot connect to daemon on port %d", port);
        return 1;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) < 0) {
        ws.ws_row = 24;
        ws.ws_col = 80;
    }
    uint32_t flags = env ? REQ_F_COPY_ENV : 0;
    if (send_request(fd, MODE_PTY, flags, 0, NULL, NULL, cwd,
                     env, env_count, ws.ws_row, ws.ws_col) < 0) {
        close(fd);
        dc_warn("failed to send request");
        return 1;
    }

    int is_tty = isatty(STDIN_FILENO);
    struct termios saved;
    if (is_tty && tcgetattr(STDIN_FILENO, &saved) == 0) {
        struct termios raw = saved;
        cfmakeraw(&raw);
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_winch;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH, &sa, &old_sa);

    struct cbuf rx = {0};
    int stdin_fd = STDIN_FILENO;
    int ret = 1;
    int done = 0;
    while (!done) {
        if (g_winch) {
            g_winch = 0;
            struct winsize nws;
            memset(&nws, 0, sizeof(nws));
            if (ioctl(STDIN_FILENO, TIOCGWINSZ, &nws) == 0) {
                uint16_t rc[2] = { nws.ws_row ? nws.ws_row : 24,
                                   nws.ws_col ? nws.ws_col : 80 };
                if (dc_send_frame(fd, FR_WINSIZE, rc, sizeof(rc)) < 0) break;
            }
        }
        struct pollfd pfds[2];
        int n = 0;
        int sock_idx = n;
        pfds[n++] = (struct pollfd){ fd, POLLIN, 0 };
        int in_idx = -1;
        if (stdin_fd >= 0) {
            in_idx = n;
            pfds[n++] = (struct pollfd){ stdin_fd, POLLIN, 0 };
        }
        int pr = poll(pfds, (nfds_t)n, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (in_idx >= 0 && (pfds[in_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t buf[4096];
            ssize_t r = read(stdin_fd, buf, sizeof(buf));
            if (r > 0) {
                if (dc_send_frame(fd, FR_DATA_IN, buf, (size_t)r) < 0) break;
            } else if (r == 0) {
                stdin_fd = -1;
            } else if (errno != EAGAIN && errno != EINTR) {
                stdin_fd = -1;
            }
        }
        if (pfds[sock_idx].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t tmp[8192];
            ssize_t r = read(fd, tmp, sizeof(tmp));
            if (r > 0) {
                if (cbuf_append(&rx, tmp, (size_t)r) < 0) break;
                for (;;) {
                    if (rx.len < sizeof(struct frame_hdr)) break;
                    struct frame_hdr h;
                    memcpy(&h, rx.data, sizeof(h));
                    if (h.len > 1024 * 1024) { done = 1; break; }
                    if (rx.len < sizeof(h) + h.len) break;
                    uint8_t *payload = rx.data + sizeof(h);
                    if (h.type == FR_DATA_OUT) {
                        dc_write_all(STDOUT_FILENO, payload, h.len);
                    } else if (h.type == FR_ERROR) {
                        fputs("dc: ", stderr);
                        dc_write_all(STDERR_FILENO, payload, h.len);
                        fputc('\n', stderr);
                        ret = 1;
                        done = 1;
                    } else if (h.type == FR_EXIT && h.len == 4) {
                        int32_t st = 0;
                        memcpy(&st, payload, 4);
                        ret = wait_status_to_code(st);
                        done = 1;
                    }
                    size_t used = sizeof(h) + h.len;
                    memmove(rx.data, rx.data + used, rx.len - used);
                    rx.len -= used;
                    if (done) break;
                }
            } else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
                done = 1;
                ret = 1;
            }
        }
    }

    if (is_tty) tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    sigaction(SIGWINCH, &old_sa, NULL);
    free(rx.data);
    close(fd);
    return ret;
}
