# DirtyClone CLI

Standalone no-APK port of [DirtyCloneAndroid](https://gitlab.com/vanshsantoshi/DirtyCloneAndroid) for arm64 Android 9+ devices on a kernel vulnerable to CVE-2026-43503. It installs a small relay into `init` through libbase's `~LogMessage` hook, stages a root daemon under `/data/local/tmp/.dirtyclone`, and lets you run commands or an interactive shell over a loopback TCP connection. It runs from Termux or an adb shell, does not need shared storage, and does not switch the caller's namespace.

## Requirements and support

- arm64 (aarch64) only. There is no 32-bit support.
- Android 9+ (API 28), because the Security Association is created through `IpSecManager`.
- A kernel vulnerable to CVE-2026-43503, specifically the missing `SKBFL_SHARED_FRAG` propagation in `skb_gro_receive()` that this exploit uses. Upstream affected ranges are 3.9 to 5.10.256, 5.11 to 5.15.207, 5.16 to 6.1.173, 6.2 to 6.6.140, 6.7 to 6.12.90, 6.13 to 6.18.32, and 6.19 to 7.0.9. The fixes landed in 5.10.257, 5.15.208, 6.1.174, 6.6.141, 6.12.91, 6.18.33, 7.0.10, and mainline v7.1-rc5. Android vendor kernels often backport fixes independently, so treat those ranges as a guide rather than a guarantee. A patched kernel does not write, and `dc` fails verification and refuses before triggering init.
- `libbase.so` with `~LogMessage` and a cold executable function large enough for the relay. Offsets and the cave are found at runtime from `/apex/com.android.base/lib64/libbase.so` or `/system/lib64/libbase.so`; if the layout does not fit, `dc` refuses before writing.
- Normal loopback UDP networking. Restricted networking mode, per-app network restrictions, or a firewall that blocks loopback UDP can make the exploit fail.
- SELinux can stay enforcing. Commands run as uid 0 in `u:r:shell:s0`, not init domain, so some operations can still be denied unless you opt into `-z` or `-P`.

Tested on a Qin F25 running Android 14 (API 34) with kernel `5.10.209-android12`, SELinux enforcing. The original DirtyCloneAndroid project reports testing on a Moto G06 Power running Android 15 with kernel `6.6.66-android15-8`, SELinux enforcing.

## Build

The build needs the Android NDK, an Android platform `android.jar`, `javac`, `d8`, `xxd`, and `llvm-objcopy`. `build.sh` defaults to `~/android-sdk/ndk/29.0.14206865` and `~/android-sdk/platforms/android-35/android.jar`; override them with `ANDROID_NDK_HOME`, `ANDROID_JAR`, and `D8`.

```sh
./build.sh
```

The result is `out/dc`, a single PIE binary with the payload core and the `SaBroker` DEX embedded. That one file is all you need to copy to another arm64 device; it extracts the broker DEX to a temporary file at runtime.

## Running

From Termux, copy `out/dc` somewhere executable such as `$HOME` or `$PREFIX/bin` and run it there. `/sdcard` is usually mounted `noexec` and SELinux blocks execution there.

From adb:

```sh
adb push out/dc /data/local/tmp/dc
adb shell chmod 755 /data/local/tmp/dc
adb shell /data/local/tmp/dc id
```

The broker is launched through `/system/bin/app_process` under the caller's UID and SELinux domain. Some ROMs restrict `app_process` in certain domains, so try the other launcher if one fails.

## Usage

```sh
dc [options] [command [args...]]
```

With no command, `dc` opens an interactive root shell over a PTY. Command mode runs the program directly with stdout and stderr kept separate and exits with the command's status.

```sh
./dc id
./dc echo -n hi
./dc -- echo -n hi
./dc -c 'id; getenforce'
./dc -s
./dc -p 31337 ls -l /data/local/tmp
```

Options are parsed until `--`, the first non-option argument, or after `-c CMD`. Everything after that is passed to the command. So `dc echo -n hi` runs `echo -n hi`, and `dc -- echo -n hi` does the same.

| Short | Long | Meaning |
| --- | --- | --- |
| `-h` | `--help` | Show help |
| `-V` | `--version` | Show version |
| `-s` | `--shell` | Interactive root shell (default with no command) |
| `-c CMD` | `--command CMD` | Run `CMD` through `/system/bin/sh -c` |
| `-S` | `--serve` | Ensure the daemon is running, print its port, exit |
| `-C` | `--connect` | Require an existing daemon and never run the exploit |
| `-1` | `--oneshot` | Daemon serves one execution request, then stops listening |
| `-p PORT` | `--port PORT` | Listener port, default `31337` |
| `-e` | `--env` | Copy caller environment and working directory |
| `-z` | `--selinux` | Attempt SELinux permissive from init context |
| `-P` | `--permissive-env` | Same as `-z -e` |
| `-r` | `--restore` | Best-effort libbase page restore with verification |
| `-v` | `--verbose` | Progress output to stderr |

`-e` and `-z` are plain boolean flags with no argument. The default environment is a fixed root shell environment with `cwd` set to `/`; `-e` copies the caller's environment and current directory, best effort. `-z` writes `0` to `/sys/fs/selinux/enforce` from the init-context payload before the shell starts. Failure is ignored and the actual SELinux state is reported after startup. That change is global until reboot and is opt-in. `-P` combines `-z` and `-e`.

## First run and staging

The first successful run patches libbase, triggers an init reap, and stages the daemon binary to `/data/local/tmp/.dirtyclone/dc`. The init-side payload has no room for the whole binary, so the shell-domain child starts a temporary toybox `nc` loader on the chosen port and the `dc` client feeds its own executable over loopback. The loader writes a temp file, sets it executable, renames it into place, and starts the daemon in the background. The staged binary persists across reboots and is reused on later boots. Before reusing a staged binary, the payload checks that it runs (`--version`); if that fails, it falls back to the loader.

The port and SELinux flag are patched into the relay core when libbase is patched. The port is therefore fixed for the current boot; later invocations must use the same `-p` value. If the daemon dies, the next init log re-enters the hook and respawns it. If init is idle, `dc` triggers another reap.

If you rebuild `dc`, remove the staged directory so the new binary is used:

```sh
adb shell rm -rf /data/local/tmp/.dirtyclone
```

You can also pre-stage the daemon with adb:

```sh
adb shell mkdir -p /data/local/tmp/.dirtyclone
adb push out/dc /data/local/tmp/.dirtyclone/dc
adb shell chmod 755 /data/local/tmp/.dirtyclone/dc
```

The daemon chmods the staged directory to `0755`; the loader creates it `0777` because init's umask is 0.

## Restore

`--restore` is opt-in and best-effort. The install client captures the original hook and cave page tails in memory and sends them to the daemon after startup; the daemon stores the snapshot at `/data/local/tmp/.dirtyclone/snapshot`, or `/data/local/tmp/.dirtyclone.snapshot` if the staged directory is not writable (for example after pre-staging from adb as the shell user). Restore fetches that snapshot, rewrites the hook page first and then the cave page ascending, and verifies both tails. If the daemon is dead but the hook is still patched, `dc` triggers an init reap to respawn the daemon from the staged binary and fetches the snapshot from it.

Restore rewrites live libbase page tails byte by byte. While the hook page is being repaired, the function body is being rewritten and an init log can execute garbage and crash init; a PID 1 crash will likely panic or reboot the device. Keep the device idle during restore. On verification failure the daemon is left running and you must reboot. If the snapshot is missing, the patch cannot be restored automatically and a reboot is the only way to clear it. A corrupt or half-patched state is refused with a reboot instruction.

Restore does not undo SELinux permissive mode, and it leaves the staged binary and snapshot under `/data/local/tmp/.dirtyclone`, or the fallback `/data/local/tmp/.dirtyclone.snapshot`. Remove them if you want to clean them up. If the hook is already original, `--restore` reports that there is nothing to restore.

## Boot timing and state

There is no boot-complete wait or settle check. Do not run `dc` immediately after boot. Let Android finish booting and the device go idle before the first exploit run, since the relay forks from PID 1 when init logs.

There is no per-boot attempt limit. State is derived from libbase on every run. An original hook entry is safe to patch; leftover cave bytes are cold and harmless. A branch whose target cave matches the expected relay is reused without writing again. A branch pointing anywhere else is refused, and you should reboot. A live hook is never rewritten.

A reboot clears the page-cache patch and leaves the staged binary and snapshot on disk.

## Port and listener security

The daemon listens on `127.0.0.1:PORT` with no authentication. Any app with the `INTERNET` permission can connect and run commands as root while the daemon is listening. Pick a different port with `-p` if you want, but the port is fixed for the current boot once the relay is installed.

`--oneshot` serves one execution request and then closes the listening socket while keeping the liveness guard open. Probes and control requests do not consume the oneshot. After that, further `dc` connections cannot reach the daemon until reboot, and the hook will not respawn it because the guard is still held. `--serve` leaves the listener running. `--connect` only talks to an existing daemon and never runs the exploit.

## How it works

`dc` asks `IpSecManager` to create an AES-GCM ESP-in-UDP Security Association, then uses CVE-2026-43503 to write into the page cache of `libbase.so` one byte at a time. The relay body is written into a cold function on a separate page, and the hot `~LogMessage` entry is replaced with a 4-byte branch into it. `dc` verifies both pages and triggers an init reap so PID 1 logs and calls `~LogMessage`.

The relay checks that it is running as uid 0 on init's main thread, probes the abstract socket `@dfi_init`, optionally sets SELinux permissive, and forks. The child adds group `2000` (`AID_SHELL`) so it can write `/data/local/tmp`, transitions to `u:r:shell:s0`, and starts the staged daemon or the `nc` loader. The daemon binds `@dfi_init` itself and keeps it open as a liveness guard. SELinux replaces inherited init-domain fds with `/sys/fs/selinux/null` during the domain transition, so the guard has to be created after the transition.

See [docs/cve-2026-43503.md](docs/cve-2026-43503.md) for the vulnerability and the byte writer, and [docs/implementation.md](docs/implementation.md) for the patching, staging, daemon, and protocol details.

## Limits

arm64 only, Android 9+ (API 28 for `IpSecManager`), and a vulnerable kernel are required. There is no 32-bit support, no caller namespace switching, no boot wait, and no authentication on the loopback listener. `-e` copies the caller environment and working directory literally, so paths from the caller may not be accessible to the root shell.

## License

GPL-3.0. See [LICENSE](LICENSE).

## Credits

This project is based on [DirtyCloneAndroid](https://gitlab.com/vanshsantoshi/DirtyCloneAndroid) by vanshsantoshi. The original project credits:

- The CVE-2026-43503 PoC (`page-cache-corruption-lpes/gro`) for the GRO primitive.
- DirtyInit for the relay wire protocol and the idea of an init-domain syscall relay.
- DFRoot and DirtyFrag for the orphan-reap trigger.

The CVE-2026-43503 vulnerability was discovered by Hyunwoo Kim and JFrog Security Research.
