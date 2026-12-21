# Implementation details

This page describes how `dc` is put together after the CVE primitive has done its job. For the vulnerability itself see [cve-2026-43503.md](cve-2026-43503.md).

## Components

`dc` is one arm64 PIE binary that contains three things:

- The client and daemon code.
- The init-side relay core, embedded as machine code.
- The `SaBroker` Java class compiled to DEX, embedded as bytes.

When `dc` needs the SA broker, it writes the embedded DEX to a temporary file readable by the caller's UID and runs it with `/system/bin/app_process`. The broker creates the `IpSecManager` SA, prints `DC_SA port=... spi=... sender=...`, and waits for stdin to close before releasing the SA.

The relay core lives in `src/payload_core.S`. It is position independent and is written into a cave in `libbase.so`. The client patches the listener port and the SELinux permissive flag into the core before writing. It is too small to hold the whole daemon, so its only jobs are checking context, optional SELinux permissive, probing the guard, and starting the staged daemon or the loader.

The daemon is the same `dc` binary running as `dc --daemon --port PORT`. It runs as uid 0 in `u:r:shell:s0`, calls `setsid()`, sets `oom_score_adj` to `-1000`, binds the liveness guard, listens on loopback TCP, and forks one handler per connection.

## Patch state and bootstrap

`dc` never keeps a boot ID or an attempt counter. It derives state from `libbase.so` on every run:

- The hook entry is the original instruction. It is safe to run the writer. Leftover relay bytes in the cave are cold and harmless.
- The hook entry is a branch and the cave matches the expected relay and configuration. The patch is live. `dc` connects to the daemon, or triggers an init reap to respawn it if needed.
- The hook entry is a branch but the cave does not match the expected relay. `dc` refuses and tells you to reboot.
- The hook is partially modified or cannot be parsed. `dc` refuses rather than writing over live code.

A live hook is never rewritten. The writer runs only when the hook entry is original.

Concurrent invocations are serialized with an abstract Unix socket lock (`@dc_boot`). After taking the lock, `dc` probes the listener again so two processes do not run the exploit twice.

If the daemon dies, its `@dfi_init` socket closes. The next time init logs, it calls `~LogMessage`, re-enters the relay, and starts the daemon again. If init is idle, `dc` triggers a reap by forking a child that forks a grandchild, exits, and lets the grandchild get reparented to PID 1 and exit. Init reaps it and logs, which fires the hook.

`--serve` ensures the daemon is alive, prints its port, and exits. `--connect` requires an existing daemon and never runs the exploit. A plain invocation connects if possible, otherwise installs the patch and starts the daemon, then runs the request.

## Writing the patch

The hook symbols are tried in order: `LogMessageD2Ev`, `LogMessageD1Ev`, and `LogMessage::LogLine`. The cave symbols are tried in order, skipping any function whose size or page tail cannot hold the relay or that shares a page with the hook. If a function crosses into the next page and has enough room there, the cave can start at that page boundary. The current list starts with `InitLogging`, `CapturedStdFd::Reset`, `WriteStringToFile`, and `fmt::v7` `to_decimal` overloads. On the tested libbase, `to_decimal<double>` at `0x21a40` has a 1472-byte tail on an isolated page and fits the 1208-byte relay.

The final relay layout is:

```
original prologue instructions
payload core
inverted prologue as epilogue
return instruction
```

The prologue and epilogue are derived from the target function so the patched function saves and restores registers like the original. BTI and PAC landing pads are preserved, and the return instruction matches the original (`RET`, `RETAA`, or `RETAB`).

The payload core checks `getuid() == 0` and `gettid() == 1` before doing anything. Other processes that map the patched library just return through the generated epilogue.

Before writing, the client saves the hook page tail and cave page tail in memory. After writing the cave, it fills the remaining cave page tail with original bytes. After writing the 4-byte branch at the hook, it repairs the hook page tail from the snapshot. It verifies both expected tails before triggering init.

If verification fails during install, the snapshot is still in memory. If the hook was never written, a retry is safe. If the hook was partially written, the client attempts an immediate restore and warns you to reboot if that fails. If the client dies mid-write, reboot is the only cleanup.

## Init payload and SELinux

The relay runs inside PID 1 in init context. It first probes the abstract socket `@dfi_init` with `bind()`. If the bind succeeds, no daemon is alive; if it fails with `EADDRINUSE`, a daemon already holds the guard and the payload returns without forking. The probe socket is closed before the fork.

The payload then forks. In the child it adds group `2000` (`AID_SHELL`) to the supplementary groups inherited from init, along with `9997` (`AID_EVERYBODY`) and `1015` (`AID_SDCARD_RW`). Group 2000 is needed because `/data/local/tmp` is `shell:shell` mode `0771` and root in shell domain has no `CAP_DAC_OVERRIDE`.

The child writes `u:r:shell:s0` to `/proc/self/attr/exec` and execs `/system/bin/sh -c ...`, which transitions it to the shell SELinux domain. The child keeps init's mount and network namespaces; only its SELinux domain changes. That transition matters for two reasons:

- Init domain cannot write `shell_data_file` under `/data/local/tmp`, while shell domain can.
- SELinux runs `flush_unauthorized_files()` when the domain changes and replaces inherited init-domain file descriptors with `/sys/fs/selinux/null`. A guard socket created in init domain would not survive the transition, so the payload only probes it and the daemon creates the real one after transitioning.

The shell command checks whether `/data/local/tmp/.dirtyclone/dc` exists and runs `--version`. If that works, it execs the staged daemon with the patched port. Otherwise it runs a toybox `nc` loader on `127.0.0.1:PORT`:

```
nc -l -s 127.0.0.1 -p PORT /system/bin/sh -c '
  echo DCL1
  cat > /data/local/tmp/.dirtyclone/dc.tmp &&
    chmod 755 .../dc.tmp &&
    mv .../dc.tmp .../dc
  .../dc --daemon --port PORT &
'
```

The `dc` client connects to the loader, sees the `DCL1` greeting, sends its own executable, and closes. The loader writes the temp file, renames it into place, and starts the daemon in the background inside the inner shell, so the shell and `nc` exit and the daemon does not inherit any init-side fds.

The staged directory is created `0777` because init's umask is 0. The daemon chmods it to `0755` after startup. Pre-staging with adb is supported: the payload accepts a staged binary owned by the shell user as long as it is executable and `--version` works.

The daemon binds and listens on `@dfi_init` itself. It retries the TCP bind on `EADDRINUSE` for up to 10 seconds while the loader's `nc` releases the port. The guard socket is kept open for the daemon's lifetime; closing it is what lets a later init log respawn the daemon.

## Daemon and protocol

The listener is `127.0.0.1:PORT` with no authentication. Each accepted connection gets a greeting, then framed messages. The greeting is `DCD1\n` from the daemon or `DCL1\n` from the loader, which lets the client tell them apart.

Frames have an 8-byte header: a type byte, three padding bytes, and a 32-bit length. Daemon to client types are `DATA_OUT` (1), `DATA_ERR` (2), `EXIT` (3), and `ERROR` (4). Client to daemon types are `DATA_IN` (1) and `WINSIZE` (2).

Each connection sends a request header with a mode, flags, command or argv, working directory, environment, and terminal size. Modes:

| Mode | Purpose |
| --- | --- |
| `0` | Run a command string through `/system/bin/sh -c` |
| `1` | Interactive shell on a PTY |
| `2` | Exec an argv directly |
| `4` | Status |
| `5` | Shutdown |
| `6` | Store restore snapshot |
| `7` | Get restore snapshot |
| `8` | Set oneshot mode |

Command mode uses separate stdout and stderr frames and returns the child's exit status. Interactive mode allocates a PTY, puts the client terminal in raw mode, forwards window size changes, and sends the shell's exit status.

The daemon main loop uses a per-connection status pipe to distinguish normal requests from probes and control requests. Status `1` means oneshot was set, `0` means a normal execution request, `3` means a control request, and `2` means a probe or invalid connection. Probes and control requests do not consume oneshot. When a normal request arrives in oneshot mode, the daemon closes the listening socket but keeps the guard open, so the hook does not respawn it.

The daemon sets `oom_score_adj` to `-1000` and runs in the root cgroup as a child of PID 1, which makes it less likely to be killed under memory pressure than an app-forked process.

## Environment and SELinux options

The default environment is fixed: `/system/bin/sh` with a system `PATH`, `HOME=/data/local/tmp`, `USER=root`, and `cwd` set to `/`. `-e` copies the caller's environment and current directory into the request, best effort, so paths from an app sandbox may not exist in the root namespace.

`-z` makes the init-context payload write `0` to `/sys/fs/selinux/enforce` before the shell exec. Failure is ignored. The client reports the actual SELinux state after startup. This is global until reboot and is never done unless requested. `-P` combines `-z` and `-e`.

## Restore and snapshots

The install client builds a snapshot from the original hook and cave page tails plus the target path and offsets, and sends it to the daemon. The daemon stores it at `/data/local/tmp/.dirtyclone/snapshot`, or `/data/local/tmp/.dirtyclone.snapshot` if the staged directory is not writable, for example when pre-staged from adb as the shell user.

`--restore` requires a live patch and a snapshot. It fetches the snapshot from the daemon. If the daemon is dead but the hook is still patched, it triggers an init reap so the daemon respawns from the staged binary and then fetches the snapshot. The snapshot is validated against the current `libbase.so` prologue bytes before any write.

The daemon stays alive during restore so the guard remains held and the hook does not respawn a second daemon. The client writes original bytes ascending, hook page first and then cave page, and verifies both tails. If verification fails, the daemon is left running and you are told to reboot. If restore succeeds, the daemon shuts down after the hook entry is original, so the resulting reap does not respawn it.

Restore has a multi-second window where the hook function body is being rewritten. An init call in that window can execute garbage and crash PID 1. Verification only checks the final bytes; it cannot make the window safe. Reboot always clears the page-cache patch without any of this risk.
