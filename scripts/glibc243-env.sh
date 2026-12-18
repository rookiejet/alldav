#!/bin/sh
# Build glibc 2.43 into a private prefix and cache it under
# ~/.cache/alldav/glibc-2.43, so the gate's allocator-sensitive
# fixtures can be exercised under the exact libc CI's
# ubuntu-latest (Ubuntu 26.04) runners ship, without a VM.
#
# Usage:
#   scripts/glibc243-env.sh            # build if missing, print usage
#   eval "$(scripts/glibc243-env.sh env)"   # set GLIBC243_* vars
#
# Then run a test binary under the 2.43 loader:
#   $GLIBC243_LD --library-path $GLIBC243_LIBPATH ./build-gcc/test-config
#
# The loader must be invoked explicitly: binaries built against
# the host libc carry its interpreter path, and running them under
# a different libc requires naming the loader (with
# --library-path covering both the prefix libdir and the system
# library dirs for non-libc dependencies).
#
# Adaptation knobs (env):
#   GLIBC243_VERSION   glibc release to build (default 2.43)
#   GLIBC243_CACHE     cache root (default ~/.cache/alldav)
#   GLIBC243_JOBS      parallel jobs (default: nproc)
set -eu

VERSION=${GLIBC243_VERSION:-2.43}
CACHE=${GLIBC243_CACHE:-$HOME/.cache/alldav}
JOBS=${GLIBC243_JOBS:-$(nproc 2>/dev/null || echo 4)}
ROOT=$CACHE/glibc-$VERSION
SRC=$ROOT/src/glibc-$VERSION
BUILD=$ROOT/build
PREFIX=$ROOT/install
LD=$PREFIX/lib/ld-linux-x86-64.so.2
TARBALL=glibc-$VERSION.tar.xz
URL=https://ftp.gnu.org/gnu/glibc/$TARBALL
# SHA-256 of the tarball as published on ftp.gnu.org at build
# time of this script (2.43).  Update with the release.
SHA256=d9c86c6b5dbddb43a3e08270c5844fc5177d19442cf5b8df4be7c07cd5fa3831

usage() {
    cat <<EOF
glibc $VERSION private-prefix environment

  cached at:  $ROOT
  loader:     $LD

Build (once, ~3 min on 16 cores):
  $0 build

Shell exports for running test binaries under it:
  eval "\$($0 env)"

Manual run example:
  $LD --library-path $PREFIX/lib:/usr/lib ./build-gcc/test-config
EOF
}

build() {
    if [ -x "$LD" ]; then
        echo "glibc $VERSION already built at $PREFIX" >&2
        return 0
    fi
    mkdir -p "$ROOT/src"
    if [ ! -f "$ROOT/src/$TARBALL" ]; then
        echo "downloading $URL" >&2
        curl -sSfL "$URL" -o "$ROOT/src/$TARBALL"
        if [ "$VERSION" = "2.43" ]; then
            echo "$SHA256  $ROOT/src/$TARBALL" | sha256sum -c - >&2
        fi
    fi
    if [ ! -d "$SRC" ]; then
        tar -xf "$ROOT/src/$TARBALL" -C "$ROOT/src"
    fi
    mkdir -p "$BUILD" "$PREFIX"
    (cd "$BUILD" && "$SRC/configure" \
        --prefix="$PREFIX" \
        --disable-werror \
        --with-locales=C >/dev/null 2>&1)
    echo "building glibc $VERSION with $JOBS jobs (log: $ROOT/build.log)" >&2
    (cd "$BUILD" && make -j"$JOBS" >"$ROOT/build.log" 2>&1 && make install >>"$ROOT/build.log" 2>&1)
    echo "built: $LD" >&2
}

envout() {
    if [ ! -x "$LD" ]; then
        echo "glibc $VERSION not built yet; run: $0 build" >&2
        exit 1
    fi
    cat <<EOF
GLIBC243_PREFIX=$PREFIX
GLIBC243_LD=$LD
GLIBC243_LIBPATH=$PREFIX/lib:/usr/lib
EOF
}

case ${1:-usage} in
    build) build ;;
    env) envout ;;
    usage) usage ;;
    *) echo "unknown command: $1" >&2; usage >&2; exit 2 ;;
esac
