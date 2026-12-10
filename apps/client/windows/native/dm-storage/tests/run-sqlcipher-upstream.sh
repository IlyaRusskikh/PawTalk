#!/bin/sh
# Disposable official SQLCipher-specific Tcl regression, not a production build.
set -eu
umask 077
printf '%s\n' \
  '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d  /spike/sources/sqlcipher-v4.20.0-api.tar.gz' \
  '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  /spike/sources/openssl-3.5.9.tar.gz' | sha256sum -c -
sed -i 's|http://deb.debian.org/|https://deb.debian.org/|g' /etc/apt/sources.list.d/debian.sources
apt-get -o Acquire::Retries=1 -o Acquire::https::Timeout=25 update > /evidence/apt-update.log 2>&1
apt-get -o Acquire::Retries=1 install -y --no-install-recommends 'tcl8.6-dev=8.6.13+dfsg-2' > /evidence/apt-install.log 2>&1
dpkg-query -W tcl8.6-dev tcl8.6 > /evidence/debian-packages.txt
stage="$(mktemp -d)"
tar -xzf /spike/sources/sqlcipher-v4.20.0-api.tar.gz -C "$stage"
cd "$stage/sqlcipher-sqlcipher-355d4db"
./configure --with-tempstore=always --enable-fts5 \
  CFLAGS='-DSQLITE_HAS_CODEC -DSQLITE_EXTRA_INIT=sqlcipher_extra_init -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown -DSQLCIPHER_TEST -DSQLITE_STMTJRNL_SPILL=-1' \
  CPPFLAGS='-I/spike/build/openssl/include' LDFLAGS='-L/spike/build/openssl -lcrypto' \
  > /evidence/configure.log 2>&1
make -j2 testfixture > /evidence/build.log 2>&1
if ./testfixture test/sqlcipher.test > /evidence/test.log 2>&1; then
  printf 'SQLCIPHER_UPSTREAM_TEST_EXIT=0\n'
else
  status=$?
  printf 'SQLCIPHER_UPSTREAM_TEST_EXIT=%s\n' "$status"
  tail -n 40 /evidence/test.log
  exit "$status"
fi
tail -n 20 /evidence/test.log
