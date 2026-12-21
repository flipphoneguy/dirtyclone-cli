#!/system/bin/sh
set -e

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$DIR"

NDK=${ANDROID_NDK_HOME:-$HOME/android-sdk/ndk/29.0.14206865}
TOOLBIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$TOOLBIN/aarch64-linux-android28-clang"
OBJCOPY="$TOOLBIN/llvm-objcopy"
ANDROID_JAR=${ANDROID_JAR:-$HOME/android-sdk/platforms/android-35/android.jar}
D8=${D8:-d8}

mkdir -p build/classes out

"$CC" -c -o build/payload_core.o src/payload_core.S
"$OBJCOPY" -O binary --only-section=.text build/payload_core.o build/payload_core.bin
xxd -i -n payload_core_bin build/payload_core.bin > build/payload_core.h
sed -i 's/^unsigned int payload_core_bin_len/static const unsigned int payload_core_bin_len/; s/^unsigned char payload_core_bin/static const unsigned char payload_core_bin/' build/payload_core.h

rm -rf build/classes
mkdir -p build/classes
javac -source 8 -target 8 -cp "$ANDROID_JAR" -d build/classes src/SaBroker.java
rm -f build/classes.dex
"$D8" --lib "$ANDROID_JAR" --output build build/classes/SaBroker.class
chmod 0444 build/classes.dex
xxd -i -n sa_broker_dex build/classes.dex > build/sa_broker_dex.h
sed -i 's/^unsigned int sa_broker_dex_len/static const unsigned int sa_broker_dex_len/; s/^unsigned char sa_broker_dex/static const unsigned char sa_broker_dex/' build/sa_broker_dex.h

"$CC" -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
    -fPIE -pie -Ibuild -o out/dc \
    src/dc.c src/util.c src/engine.c src/client.c src/daemon.c

ls -l out/dc
