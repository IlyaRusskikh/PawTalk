#!/bin/sh
# Disposable upstream regression; never installs or links PawTalk production code.
set -eu
umask 077
printf '%s\n' '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  /spike/sources/openssl-3.5.9.tar.gz' | sha256sum -c -
stage="$(mktemp -d)"
tar -xzf /spike/sources/openssl-3.5.9.tar.gz -C "$stage"
cd "$stage/openssl-3.5.9"
./Configure linux-x86_64 no-shared > /evidence/configure.log 2>&1
make -j2 > /evidence/build.log 2>&1
if make test > /evidence/test.log 2>&1; then
  printf 'OPENSSL_UPSTREAM_TEST_EXIT=0\n'
else
  status=$?
  printf 'OPENSSL_UPSTREAM_TEST_EXIT=%s\n' "$status"
  tail -n 40 /evidence/test.log
  exit "$status"
fi
tail -n 15 /evidence/test.log
