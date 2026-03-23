#!/bin/bash
set -e

mkdir -p /kbuild
tar xf source.tar.xz -C /kbuild --strip-components=1
cp config-arm64 /kbuild/.config

cd /kbuild
echo "CONFIG_LOCALVERSION=\"-ajd.$(date +%Y%m%d.%H%M%S)\"" >> .config
make olddefconfig
make -j$((`nproc`-1))
cp arch/arm64/boot/Image /kernel/vmlinux
