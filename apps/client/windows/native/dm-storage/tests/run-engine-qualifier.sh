#!/bin/sh
set -eu
umask 077
base=/spike/build
test=/repo/apps/client/windows/native/dm-storage/tests/sqlcipher-engine-qualifier.c
printf '%s\n' \
  '8cd2347d18886fee4651153fabeeeffb7cec008700987dab1c00261febc4220f  /spike/build/sqlcipher/sqlite3.c' \
  'e36eb6ed4de77e56a633866a8f84ed339785662d0cf79cf099f420b638bf28ec  /spike/build/sqlcipher/sqlite3.h' \
  'a55bdee3534b6e4ce1eeab7157a97a15b803fbd392735cbf7d26fcb7f13d3f47  /spike/build/sqlcipher/sqlite3.o' \
  '0433c7e6c7fa4e9cf7ee917574ce27ece08db229a29350f7c88ab62c34ddaf5e  /spike/build/openssl/libcrypto.a' \
  '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  /spike/sources/openssl-3.5.9.tar.gz' | sha256sum -c -
stage="$(mktemp -d)"
mkdir "$stage/work"
cd "$stage"
gcc -O2 -Wall -Wextra -Werror -pthread -I"$base/sqlcipher" -I"$base/openssl/include" \
  -DSQLITE_HAS_CODEC "$test" "$base/sqlcipher/sqlite3.o" "$base/openssl/libcrypto.a" \
  -ldl -lm -o engine-qualifier
printf 'probe_sha256='; sha256sum engine-qualifier
cd "$stage/work"
SQLITE_TMPDIR="$stage/work" TMPDIR="$stage/work" "$stage/engine-qualifier"
