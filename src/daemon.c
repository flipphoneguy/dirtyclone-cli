#define _GNU_SOURCE
#include "dc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void sigchld_reap(int sig) {
    (void)sig;
    int saved = errno;
    int st;
    while (waitpid(-1, &st, WNOHANG) > 0) {}
    errno = saved;
}

static int read_u32_string(int fd, char **out) {
    uint32_t len = 0;
    if (dc_read_exact(fd, &len, 4) < 0) return -1;
    if (len > 1024 * 1024) return -1;
    char *s = malloc((size_t)len + 1);
    if (!s) return -1;
    if (len && dc_read_exact(fd, s, len) < 0) { free(s); return -1; }
    s[len] = '\0';
    *out = s;
    return 0;
}

static int write_snapshot_file(const char *tmp, const char *path,
                               const uint8_t *data, size_t len) {
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int rc = dc_write_all(fd, data, len);
    if (rc == 0) fsync(fd);
    close(fd);
    if (rc < 0) { unlink(tmp); return -1; }
    if (rename(tmp, path) < 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int daemon_write_snapshot(const uint8_t *data, size_t len) {
    mkdir(DC_STAGE_DIR, 0755);
    if (write_snapshot_file(DC_SNAP_TMP, DC_SNAP_PATH, data, len) == 0)
        return 0;
    return write_snapshot_file(DC_SNAP_FALLBACK_TMP, DC_SNAP_FALLBACK, data, len);
}

static int read_snapshot_file(const char *path, uint8_t **out, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size <= 0 || st.st_size > 1024 * 1024) {
        close(fd);
        return -1;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) { close(fd); return -1; }
    if (dc_read_exact(fd, buf, (size_t)st.st_size) < 0) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *out = buf;
    *out_len = (size_t)st.st_size;
    return 0;
}

static int daemon_read_snapshot(uint8_t **out, size_t *out_len) {
    if (read_snapshot_file(DC_SNAP_PATH, out, out_len) == 0) return 0;
    return read_snapshot_file(DC_SNAP_FALLBACK, out, out_len);
}

static int exec_with_path(char **argv, char **envp) {
    if (strchr(argv[0], '/')) {
        execve(argv[0], argv, envp);
        return -1;
    }
    const char *path = "/system/bin:/system_ext/bin:/product/bin:/vendor/bin:/odm/bin";
    for (char **e = envp; e && *e; e++) {
        if (strncmp(*e, "PATH=", 5) == 0) { path = *e + 5; break; }
    }
    char *copy = strdup(path);
    if (!copy) return -1;
    int last_errno = ENOENT;
    char cand[PATH_MAX];
    char *save = NULL;
    for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        if (snprintf(cand, sizeof(cand), "%s/%s", dir, argv[0]) >= (int)sizeof(cand))
            continue;
        execve(cand, argv, envp);
        if (errno != ENOENT && errno != ENOTDIR) last_errno = errno;
    }
    free(copy);
    errno = last_errno;
    return -1;
}

static void kill_and_reap(pid_t pid, int *status) {
    if (pid <= 0) return;
    kill(pid, SIGHUP);
    for (int i = 0; i < 20; i++) {
        pid_t r = waitpid(pid, status, WNOHANG);
        if (r == pid || r < 0) return;
        usleep(20000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, status, 0) < 0 && errno == EINTR) {}
}

static void run_command(int fd, char **argv, char **envp, const char *cwd) {
    int outp[2], errp[2];
    if (pipe2(outp, O_CLOEXEC) < 0) {
        dc_send_error(fd, "pipe failed");
        return;
    }
    if (pipe2(errp, O_CLOEXEC) < 0) {
        close(outp[0]); close(outp[1]);
        dc_send_error(fd, "pipe failed");
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(outp[0]); close(outp[1]);
        close(errp[0]); close(errp[1]);
        dc_send_error(fd, "fork failed");
        return;
    }
    if (pid == 0) {
        close(fd);
        close(outp[0]);
        close(errp[0]);
        dup2(outp[1], 1);
        dup2(errp[1], 2);
        close(outp[1]);
        close(errp[1]);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) { dup2(devnull, 0); if (devnull > 2) close(devnull); }
        if (cwd && *cwd) chdir(cwd);
        exec_with_path(argv, envp);
        dprintf(2, "dc: %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    close(outp[1]);
    close(errp[1]);
    dc_set_nonblock(outp[0]);
    dc_set_nonblock(errp[0]);
    int open_out = 1, open_err = 1;
    uint8_t buf[8192];
    int aborted = 0;
    while (open_out || open_err) {
        struct pollfd pfds[2];
        int n = 0;
        if (open_out) pfds[n++] = (struct pollfd){ outp[0], POLLIN, 0 };
        if (open_err) pfds[n++] = (struct pollfd){ errp[0], POLLIN, 0 };
        int pr = poll(pfds, (nfds_t)n, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            int is_out = open_out && pfds[i].fd == outp[0];
            ssize_t r = read(pfds[i].fd, buf, sizeof(buf));
            if (r > 0) {
                if (dc_send_frame(fd, is_out ? FR_DATA_OUT : FR_DATA_ERR, buf, (size_t)r) < 0) {
                    aborted = 1;
                    break;
                }
            } else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
                if (is_out) open_out = 0; else open_err = 0;
                close(pfds[i].fd);
            }
        }
        if (aborted) break;
    }
    if (aborted) {
        kill_and_reap(pid, NULL);
    } else {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        dc_send_exit(fd, status);
    }
    if (open_out) close(outp[0]);
    if (open_err) close(errp[0]);
}

struct dynbuf {
    uint8_t *data;
    size_t len;
    size_t cap;
};

static int dynbuf_append(struct dynbuf *b, const uint8_t *data, size_t len) {
    if (len > 1024 * 1024 || b->len + len > 1024 * 1024) return -1;
    if (b->len + len > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 8192;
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

static void dynbuf_consume(struct dynbuf *b, size_t n) {
    if (n >= b->len) { b->len = 0; return; }
    memmove(b->data, b->data + n, b->len - n);
    b->len -= n;
}

static void run_pty(int fd, char **envp, const char *cwd,
                    uint32_t rows, uint32_t cols) {
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || grantpt(master) < 0 || unlockpt(master) < 0) {
        dc_send_error(fd, "cannot allocate pty");
        if (master >= 0) close(master);
        return;
    }
    char *sname = ptsname(master);
    if (!sname) {
        dc_send_error(fd, "ptsname failed");
        close(master);
        return;
    }
    char slave_path[128];
    snprintf(slave_path, sizeof(slave_path), "%s", sname);
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)(rows ? rows : 24);
    ws.ws_col = (unsigned short)(cols ? cols : 80);
    ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        dc_send_error(fd, "fork failed");
        close(master);
        return;
    }
    if (pid == 0) {
        close(fd);
        close(master);
        setsid();
        int slave = open(slave_path, O_RDWR | O_NOCTTY);
        if (slave < 0) _exit(126);
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        if (slave > 2) close(slave);
        if (cwd && *cwd) chdir(cwd);
        char *shargv[] = { "/system/bin/sh", "-l", NULL };
        exec_with_path(shargv, envp);
        dprintf(2, "dc: shell: %s\r\n", strerror(errno));
        _exit(127);
    }
    dc_set_nonblock(master);
    struct dynbuf in = {0};
    struct dynbuf rx = {0};
    int status = 0;
    int done = 0;
    int client_gone = 0;

    while (!done) {
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = master;
        pfds[1].events = POLLIN | (in.len ? POLLOUT : 0);
        pfds[1].revents = 0;
        int pr = poll(pfds, 2, 200);
        if (pr < 0 && errno != EINTR) break;

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t tmp[8192];
            ssize_t n = read(fd, tmp, sizeof(tmp));
            if (n > 0) {
                if (dynbuf_append(&rx, tmp, (size_t)n) < 0) {
                    client_gone = 1;
                } else {
                    for (;;) {
                        if (rx.len < sizeof(struct frame_hdr)) break;
                        struct frame_hdr h;
                        memcpy(&h, rx.data, sizeof(h));
                        if (h.len > 1024 * 1024) { client_gone = 1; break; }
                        if (rx.len < sizeof(h) + h.len) break;
                        const uint8_t *payload = rx.data + sizeof(h);
                        if (h.type == FR_DATA_IN) {
                            if (dynbuf_append(&in, payload, h.len) < 0) client_gone = 1;
                        } else if (h.type == FR_WINSIZE && h.len == 4) {
                            uint16_t r, c;
                            memcpy(&r, payload, 2);
                            memcpy(&c, payload + 2, 2);
                            struct winsize nws;
                            memset(&nws, 0, sizeof(nws));
                            nws.ws_row = r ? r : 24;
                            nws.ws_col = c ? c : 80;
                            ioctl(master, TIOCSWINSZ, &nws);
                        }
                        dynbuf_consume(&rx, sizeof(h) + h.len);
                        if (client_gone) break;
                    }
                }
                if (client_gone) break;
            } else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
                client_gone = 1;
                break;
            }
        }

        if (in.len && (pfds[1].revents & POLLOUT)) {
            ssize_t n = write(master, in.data, in.len);
            if (n > 0) {
                dynbuf_consume(&in, (size_t)n);
            } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
                dynbuf_consume(&in, in.len);
            }
        }

        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t tmp[4096];
            for (;;) {
                ssize_t n = read(master, tmp, sizeof(tmp));
                if (n > 0) {
                    if (dc_send_frame(fd, FR_DATA_OUT, tmp, (size_t)n) < 0) {
                        client_gone = 1;
                        break;
                    }
                } else if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    break;
                } else {
                    done = 1;
                    break;
                }
            }
        }
        if (client_gone) break;

        if (!done) {
            int wst = 0;
            pid_t r = waitpid(pid, &wst, WNOHANG);
            if (r == pid) {
                status = wst;
                done = 1;
                for (;;) {
                    uint8_t tmp[4096];
                    ssize_t n = read(master, tmp, sizeof(tmp));
                    if (n > 0) {
                        if (dc_send_frame(fd, FR_DATA_OUT, tmp, (size_t)n) < 0) break;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    if (client_gone) {
        kill_and_reap(pid, &status);
    } else {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (!client_gone) dc_send_exit(fd, status);
    close(master);
    free(in.data);
    free(rx.data);
}

static char **default_env(void) {
    static char *env[] = {
        "PATH=/system/bin:/system_ext/bin:/system/bin:/product/bin:/vendor/bin:/odm/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin",
        "HOME=/data/local/tmp",
        "USER=root",
        "SHELL=/system/bin/sh",
        "TERM=xterm-256color",
        "ANDROID_ROOT=/system",
        "ANDROID_DATA=/data",
        NULL
    };
    return env;
}

static void free_strv(char **v, int n) {
    if (!v) return;
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

static void handle_conn(int fd, int status_fd, int port, int oneshot,
                        pid_t daemon_pid) {
    char g[5] = "DCD1\n";
    if (dc_write_all(fd, g, 5) < 0) goto out_probe;
    struct req_hdr h;
    if (dc_read_exact(fd, &h, sizeof(h)) < 0) goto out_probe;
    if (h.magic != REQ_MAGIC) goto out_probe;
    struct timeval zero_tv = {0, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));

    char cls = 2;
    if (h.mode == MODE_SET_ONESHOT) {
        cls = 1;
    } else if (h.mode == MODE_SH_CMD || h.mode == MODE_PTY ||
               h.mode == MODE_ARGV) {
        cls = 0;
    } else if (h.mode == MODE_STATUS || h.mode == MODE_SHUTDOWN ||
               h.mode == MODE_STORE_SNAP || h.mode == MODE_GET_SNAP) {
        cls = 3;
    }
    (void)dc_write_all(status_fd, &cls, 1);
    close(status_fd);
    if (cls == 2) {
        dc_send_error(fd, "unknown request mode");
        return;
    }
    if (h.mode == MODE_SET_ONESHOT) {
        dc_send_exit(fd, 0);
        return;
    }

    if (h.mode == MODE_STATUS) {
        char msg[256];
        snprintf(msg, sizeof(msg), "pid=%d port=%d oneshot=%d uid=%d\n",
                 (int)daemon_pid, port, oneshot, (int)getuid());
        dc_send_frame(fd, FR_DATA_OUT, msg, strlen(msg));
        dc_send_exit(fd, 0);
        return;
    }
    if (h.mode == MODE_SHUTDOWN) {
        dc_send_exit(fd, 0);
        if (daemon_pid > 1) kill(daemon_pid, SIGTERM);
        return;
    }
    if (h.mode == MODE_STORE_SNAP) {
        size_t len = h.cmd_len;
        if (len < sizeof(struct snap_hdr) || len > 1024 * 1024) {
            dc_send_error(fd, "bad snapshot size");
            return;
        }
        uint8_t *data = malloc(len);
        if (!data || dc_read_exact(fd, data, len) < 0) {
            free(data);
            dc_send_error(fd, "short snapshot");
            return;
        }
        struct snap_hdr sh;
        memcpy(&sh, data, sizeof(sh));
        if (sh.magic != SNAP_MAGIC || sh.version != SNAP_VERSION) {
            free(data);
            dc_send_error(fd, "bad snapshot magic");
            return;
        }
        int rc = daemon_write_snapshot(data, len);
        free(data);
        if (rc < 0) dc_send_error(fd, "cannot store snapshot");
        else dc_send_exit(fd, 0);
        return;
    }
    if (h.mode == MODE_GET_SNAP) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (daemon_read_snapshot(&data, &len) < 0) {
            dc_send_error(fd, "no snapshot");
            return;
        }
        dc_send_frame(fd, FR_DATA_OUT, data, len);
        dc_send_exit(fd, 0);
        free(data);
        return;
    }

    if (h.mode != MODE_SH_CMD && h.mode != MODE_ARGV && h.mode != MODE_PTY) {
        dc_send_error(fd, "unknown request mode");
        return;
    }
    if (h.cmd_len > 1024 * 1024 || h.cwd_len > 65536 ||
        h.argc > 4096 || h.env_count > 8192) {
        dc_send_error(fd, "request too large");
        return;
    }
    char *cmd = NULL;
    if (h.cmd_len) {
        cmd = malloc((size_t)h.cmd_len + 1);
        if (!cmd || dc_read_exact(fd, cmd, h.cmd_len) < 0) {
            free(cmd);
            dc_send_error(fd, "short command");
            return;
        }
        cmd[h.cmd_len] = '\0';
    }
    char **args = NULL;
    if (h.argc) {
        args = calloc((size_t)h.argc + 1, sizeof(char *));
        if (!args) { free(cmd); dc_send_error(fd, "oom"); return; }
        for (uint32_t i = 0; i < h.argc; i++) {
            if (read_u32_string(fd, &args[i]) < 0) {
                free_strv(args, (int)h.argc);
                free(cmd);
                dc_send_error(fd, "short argv");
                return;
            }
        }
    }
    char *cwd = NULL;
    if (h.cwd_len) {
        cwd = malloc((size_t)h.cwd_len + 1);
        if (!cwd || dc_read_exact(fd, cwd, h.cwd_len) < 0) {
            free(cwd);
            free_strv(args, (int)h.argc);
            free(cmd);
            dc_send_error(fd, "short cwd");
            return;
        }
        cwd[h.cwd_len] = '\0';
    }
    char **env = NULL;
    if ((h.flags & REQ_F_COPY_ENV) && h.env_count) {
        env = calloc((size_t)h.env_count + 1, sizeof(char *));
        if (!env) { free(cwd); free_strv(args, (int)h.argc); free(cmd); dc_send_error(fd, "oom"); return; }
        for (uint32_t i = 0; i < h.env_count; i++) {
            if (read_u32_string(fd, &env[i]) < 0) {
                free_strv(env, (int)h.env_count);
                free(cwd);
                free_strv(args, (int)h.argc);
                free(cmd);
                dc_send_error(fd, "short env");
                return;
            }
        }
    }
    char **envp = env ? env : default_env();

    if (h.mode == MODE_PTY) {
        run_pty(fd, envp, cwd, h.rows, h.cols);
    } else if (h.mode == MODE_SH_CMD) {
        if (!cmd) {
            dc_send_error(fd, "missing command");
        } else {
            size_t n = 3 + (size_t)h.argc;
            char **argv = calloc(n + 1, sizeof(char *));
            if (!argv) {
                dc_send_error(fd, "oom");
            } else {
                argv[0] = "/system/bin/sh";
                argv[1] = "-c";
                argv[2] = cmd;
                for (uint32_t i = 0; i < h.argc; i++) argv[3 + i] = args[i];
                run_command(fd, argv, envp, cwd);
                free(argv);
            }
        }
    } else {
        if (!args || h.argc == 0) {
            dc_send_error(fd, "missing argv");
        } else {
            run_command(fd, args, envp, cwd);
        }
    }

    free(cwd);
    if (env) free_strv(env, (int)h.env_count);
    free_strv(args, (int)h.argc);
    free(cmd);
    return;

out_probe:
    {
        char b = 2;
        (void)dc_write_all(status_fd, &b, 1);
        close(status_fd);
    }
}

static void drain_guard(int guard) {
    if (guard < 0) return;
    for (;;) {
        int g = accept4(guard, NULL, NULL, SOCK_CLOEXEC);
        if (g >= 0) {
            close(g);
            continue;
        }
        if (errno == EINTR) continue;
        break;
    }
}

static int create_guard_socket(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path + 1, "dfi_init", 8);
    if (bind(fd, (struct sockaddr *)&sa, 2 + 1 + 8) < 0 ||
        listen(fd, 4) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int dc_daemon_main(int argc, char **argv) {
    int port = DC_DEFAULT_PORT;
    int oneshot = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--daemon") == 0) continue;
        if (strcmp(argv[i], "--oneshot") == 0) { oneshot = 1; continue; }
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            if (dc_parse_port(argv[++i], &port) < 0) return 1;
            continue;
        }
        return 1;
    }

    setsid();
    chdir("/");
    chmod(DC_STAGE_DIR, 0755);

    int guard = create_guard_socket();
    if (guard < 0) return 1;

    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        dup2(devnull, 0);
        dup2(devnull, 1);
        dup2(devnull, 2);
        if (devnull > 2) close(devnull);
    }
    for (int fd = 3; fd < 1024; fd++) {
        if (fd != guard) close(fd);
    }

    int ofd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (ofd >= 0) {
        (void)dc_write_all(ofd, "-1000", 5);
        close(ofd);
    }

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int bound = 0;
    for (int attempt = 0; attempt < 200; attempt++) {
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
            break;
        }
        if (errno != EADDRINUSE) break;
        usleep(50000);
    }
    if (!bound) return 1;
    if (listen(lfd, 16) < 0) return 1;

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigchld_reap;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);

    int lfd_closed = 0;
    pid_t daemon_pid = getpid();
    for (;;) {
        if (!lfd_closed) {
            struct pollfd pfds[2];
            int gi = -1;
            int n = 0;
            pfds[n].fd = lfd;
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            int li = n++;
            if (guard >= 0) {
                gi = n;
                pfds[n].fd = guard;
                pfds[n].events = POLLIN;
                pfds[n].revents = 0;
                n++;
            }
            int pr = poll(pfds, (nfds_t)n, -1);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (gi >= 0 && (pfds[gi].revents & POLLIN))
                drain_guard(guard);
            if (!(pfds[li].revents & POLLIN))
                continue;
        } else {
            if (guard < 0) {
                for (;;) pause();
            }
            struct pollfd pfd = { guard, POLLIN, 0 };
            int pr = poll(&pfd, 1, -1);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pfd.revents & POLLIN)
                drain_guard(guard);
            continue;
        }

        int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int pp[2];
        if (pipe2(pp, O_CLOEXEC) < 0) {
            close(c);
            continue;
        }
        pid_t pid = fork();
        if (pid < 0) {
            close(c);
            close(pp[0]);
            close(pp[1]);
            continue;
        }
        if (pid == 0) {
            close(lfd);
            if (guard >= 0) close(guard);
            close(pp[0]);
            signal(SIGCHLD, SIG_DFL);
            struct timeval tv = { 5, 0 };
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            handle_conn(c, pp[1], port, oneshot, daemon_pid);
            close(c);
            _exit(0);
        }
        close(c);
        close(pp[1]);
        char st = 2;
        ssize_t r;
        do {
            r = read(pp[0], &st, 1);
        } while (r < 0 && errno == EINTR);
        close(pp[0]);
        if (r == 1 && st == 1) {
            oneshot = 1;
        } else if (r == 1 && st == 0 && oneshot) {
            close(lfd);
            lfd = -1;
            lfd_closed = 1;
        }
    }
    return 0;
}
