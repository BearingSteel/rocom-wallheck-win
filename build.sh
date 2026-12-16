#!/bin/sh
# 只依赖本文件夹内的源码、vendor 和 roco-overlay/pet_ranges.txt,编译出 RocoWallhack 正式版/调试版。
set -eu
cd "$(dirname "$0")"
./roco-overlay/build.sh
