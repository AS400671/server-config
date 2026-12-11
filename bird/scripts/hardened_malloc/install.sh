#!/bin/sh
#!/usr/bin/env bash

# get dependencies
apt install -y git build-essential clang make

# build
git clone https://github.com/GrapheneOS/hardened_malloc.git
cd hardened_malloc
make -j"$(nproc)"

# install
cd out/
ls -lh libhardened_malloc.so
make test
install -o root -g root -m 0755   libhardened_malloc.so   /usr/local/lib/libhardened_malloc.so
