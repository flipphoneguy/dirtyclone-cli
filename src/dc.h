#ifndef DC_H
#define DC_H

#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <limits.h>

#define DC_VERSION "0.1"
#define DC_DEFAULT_PORT 31337

#define DC_STAGE_DIR "/data/local/tmp/.dirtyclone"
#define DC_STAGE_PATH "/data/local/tmp/.dirtyclone/dc"
#define DC_SNAP_PATH "/data/local/tmp/.dirtyclone/snapshot"
#define DC_SNAP_TMP "/data/local/tmp/.dirtyclone/snapshot.tmp"
#define DC_SNAP_FALLBACK "/data/local/tmp/.dirtyclone.snapshot"
#define DC_SNAP_FALLBACK_TMP "/data/local/tmp/.dirtyclone.snapshot.tmp"

#define REQ_MAGIC 0x31514344u   /* "DCQ1" */
#define SNAP_MAGIC 0x31534344u  /* "DCS1" */
#define SNAP_VERSION 1u

enum {
    MODE_SH_CMD = 0,
    MODE_PTY = 1,
    MODE_ARGV = 2,
    MODE_STATUS = 4,
    MODE_SHUTDOWN = 5,
    MODE_STORE_SNAP = 6,
    MODE_GET_SNAP = 7,
    MODE_SET_ONESHOT = 8,
};

enum {
    FR_DATA_OUT = 1,
    FR_DATA_ERR = 2,
    FR_EXIT = 3,
    FR_ERROR = 4,
    FR_DATA_IN = 1,
    FR_WINSIZE = 2,
};

#define REQ_F_COPY_ENV 1u

struct req_hdr {
    uint32_t magic;
    uint32_t mode;
    uint32_t flags;
    uint32_t argc;
    uint32_t cmd_len;
    uint32_t cwd_len;
    uint32_t env_count;
    uint32_t rows;
    uint32_t cols;
    uint32_t reserved[7];
};

struct snap_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t hook_off;
    uint32_t hook_len;
    uint32_t cave_off;
    uint32_t cave_len;
    uint32_t path_len;
    uint32_t blob_len;
};

struct frame_hdr {
    uint32_t type;
    uint32_t len;
};

typedef struct {
    uint64_t func_offset;
    uint64_t func_size;
    uint8_t prologue[28];
    int prologue_count;
    int ret_offset;
    int found;
    int bti_skip;
    uint32_t word0;
} elf_result_t;

typedef enum {
    STATE_ORIGINAL = 0,
    STATE_PATCHED = 1,
    STATE_CORRUPT = 2,
    STATE_ERROR = 3,
} dc_state_kind;

typedef struct {
    dc_state_kind kind;
    char libbase[PATH_MAX];
    elf_result_t elf;
    off_t hook_off;
    uint64_t hook_va;
    off_t cave_off;
    uint32_t port;
    uint32_t flags;
    char detail[256];
} dc_state_t;

/* util.c */
extern int g_verbose;
void dc_warn(const char *fmt, ...);
void dc_vlog(const char *fmt, ...);
int dc_write_all(int fd, const void *buf, size_t len);
int dc_read_exact(int fd, void *buf, size_t len);
int dc_send_frame(int fd, uint32_t type, const void *data, size_t len);
int dc_send_exit(int fd, int32_t status);
int dc_send_error(int fd, const char *msg);
int dc_set_nonblock(int fd);
int dc_parse_port(const char *s, int *out);
int dc_trigger_init_reap(void);
int dc_probe_relay(void);
int dc_tcp_connect(int port, int timeout_ms);
int dc_read_greeting(int fd, char out[5], int timeout_ms);
int dc_feed_self_binary(int fd);
/* 0 daemon ready, 1 none, 2 other listener/error */
int dc_check_daemon(int port, int wait_ms, int feed_loader);
int dc_wait_daemon(int port, int timeout_ms);
int dc_acquire_boot_lock(void);
void dc_release_boot_lock(int fd);

/* engine.c */
int dc_detect_state(dc_state_t *st);
int dc_install_patch(dc_state_t *st, int port, int selinux,
                     uint8_t **snap_blob, size_t *snap_len);
int dc_restore_patch(const dc_state_t *st, const uint8_t *snap_blob,
                     size_t snap_len);

/* client.c */
int dc_control(int port, uint32_t mode, const void *data, size_t len,
               uint8_t **reply, size_t *reply_len, int *status);
int dc_store_snapshot(int port, const uint8_t *blob, size_t len);
int dc_get_snapshot(int port, uint8_t **blob, size_t *len);
int dc_set_oneshot(int port);
int dc_shutdown_daemon(int port);
int dc_bootstrap(int port, int selinux, int oneshot);
int dc_run_interactive(int port, const char *cwd, char **env, int env_count,
                       int verbose);
int dc_request_argv(int port, char **argv, int argc, const char *cwd,
                    char **env, int env_count, int verbose);
int dc_request_sh(int port, const char *cmd, char **args, int argc,
                  const char *cwd, char **env, int env_count, int verbose);

/* daemon.c */
int dc_daemon_main(int argc, char **argv);

#endif
