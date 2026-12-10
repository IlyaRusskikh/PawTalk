/* Isolated engine qualification. Run only in a disposable, empty directory. */
#define _POSIX_C_SOURCE 200809L
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <dirent.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static const char marker[] = "PAWTALK-ENGINE-CANARY-\xD1\x91\xD0\xB6\xD0\xB8\xD0\xBA-2026";
static unsigned char key[32];

static void need(bool ok, const char *why) {
  if (!ok) { fprintf(stderr, "FAIL %s\n", why); exit(1); }
}
static void sql(sqlite3 *db, const char *query) {
  int rc = sqlite3_exec(db, query, NULL, NULL, NULL);
  if (rc != SQLITE_OK) { fprintf(stderr, "FAIL SQL rc=%d %s\n", rc, sqlite3_errmsg(db)); exit(1); }
}
static sqlite3_int64 number(sqlite3 *db, const char *query) {
  sqlite3_stmt *stmt = NULL;
  need(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK, "prepare number");
  need(sqlite3_step(stmt) == SQLITE_ROW, "number row");
  sqlite3_int64 result = sqlite3_column_int64(stmt, 0);
  need(sqlite3_step(stmt) == SQLITE_DONE, "single number row");
  need(sqlite3_finalize(stmt) == SQLITE_OK, "finalize number");
  return result;
}
static void text_value(sqlite3 *db, const char *query, const char *expected) {
  sqlite3_stmt *stmt = NULL;
  need(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK, "prepare text PRAGMA");
  need(sqlite3_step(stmt) == SQLITE_ROW, "text PRAGMA row");
  const char *actual = (const char *) sqlite3_column_text(stmt, 0);
  need(actual != NULL && strncmp(actual, expected, strlen(expected)) == 0, "text PRAGMA version/provider");
  need(sqlite3_finalize(stmt) == SQLITE_OK, "finalize text PRAGMA");
}
static sqlite3 *open_db(const char *file, bool encrypted) {
  sqlite3 *db = NULL;
  need(sqlite3_open_v2(file, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open DB");
  if (encrypted) {
    static const char digits[] = "0123456789abcdef";
    char raw[68] = "x'";
    for (size_t i = 0; i < sizeof(key); ++i) {
      raw[2 + 2 * i] = digits[key[i] >> 4]; raw[3 + 2 * i] = digits[key[i] & 15];
    }
    raw[66] = '\''; raw[67] = 0;
    int rc = sqlite3_key_v2(db, "main", raw, 67);
    OPENSSL_cleanse(raw, sizeof(raw));
    need(rc == SQLITE_OK, "set raw key");
  }
  return db;
}
static void put(sqlite3 *db, const char *query, const char *value) {
  sqlite3_stmt *stmt = NULL;
  need(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK, "prepare marker");
  need(sqlite3_bind_text(stmt, 1, value, -1, SQLITE_STATIC) == SQLITE_OK, "bind marker");
  need(sqlite3_step(stmt) == SQLITE_DONE, "write marker");
  need(sqlite3_finalize(stmt) == SQLITE_OK, "finalize marker");
}
static bool contains(const char *file) {
  FILE *in = fopen(file, "rb");
  need(in != NULL, "open scan file");
  unsigned char buffer[8192 + sizeof(marker)];
  size_t overlap = 0, got;
  bool found = false;
  while ((got = fread(buffer + overlap, 1, 8192, in)) != 0) {
    size_t size = got + overlap;
    for (size_t i = 0; i + sizeof(marker) - 1 <= size; ++i)
      if (memcmp(buffer + i, marker, sizeof(marker) - 1) == 0) found = true;
    if (found) break;
    overlap = size < sizeof(marker) - 2 ? size : sizeof(marker) - 2;
    memmove(buffer, buffer + size - overlap, overlap);
  }
  need(!ferror(in), "read scan file");
  need(fclose(in) == 0, "close scan file");
  return found;
}
static int scan(const char *prefix, bool expect_marker) {
  DIR *dir = opendir("."); need(dir != NULL, "open disposable directory");
  int files = 0, matches = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strncmp(entry->d_name, prefix, strlen(prefix)) != 0) continue;
    struct stat status;
    need(lstat(entry->d_name, &status) == 0 && S_ISREG(status.st_mode), "no scan symlink/nonfile");
    ++files;
    matches += contains(entry->d_name) ? 1 : 0;
  }
  need(closedir(dir) == 0, "close disposable directory");
  need(files > 0, "scan at least one file");
  need(expect_marker ? matches > 0 : matches == 0, "physical marker scan");
  printf("PASS scan %s files=%d marker_files=%d\n", prefix, files, matches);
  return files;
}
static void scan_keyed_directory(void) {
  DIR *dir = opendir("."); need(dir != NULL, "open keyed work directory");
  int checked = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_name[0] == '.' || strncmp(entry->d_name, "plain-", 6) == 0) continue;
    struct stat status;
    need(lstat(entry->d_name, &status) == 0 && S_ISREG(status.st_mode), "no keyed temp symlink/nonfile");
    need(!contains(entry->d_name), "no physical marker in keyed or scratch file");
    ++checked;
  }
  need(closedir(dir) == 0 && checked >= 2, "scanned keyed files");
  printf("PASS keyed and scratch directory files=%d marker_files=0\n", checked);
}
static void qualify_wal(bool encrypted) {
  const char *file = encrypted ? "cipher-wal.db" : "plain-wal.db";
  sqlite3 *db = open_db(file, encrypted);
  sql(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0; PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON");
  need(number(db, "PRAGMA synchronous") == 2, "WAL synchronous FULL");
  need(number(db, "PRAGMA temp_store") == 2, "temp store MEMORY");
  sql(db, "CREATE TABLE messages(id INTEGER PRIMARY KEY, body TEXT NOT NULL);"
          "CREATE VIRTUAL TABLE messages_fts USING fts5(body, tokenize='unicode61');"
          "CREATE TABLE schema_meta(version INTEGER NOT NULL); INSERT INTO schema_meta VALUES(1)");
  put(db, "INSERT INTO messages(body) VALUES(?)", marker);
  put(db, "INSERT INTO messages_fts(body) VALUES(?)", marker);
  sql(db, "PRAGMA wal_checkpoint(TRUNCATE)");
  put(db, "INSERT INTO messages(body) VALUES(?)", marker);
  if (!encrypted) {
    need(contains("plain-wal.db"), "plaintext WAL control DB marker");
    need(contains("plain-wal.db-wal"), "plaintext WAL control live journal marker");
    puts("PASS named plaintext WAL controls: DB and live WAL contain marker");
  }
  scan(encrypted ? "cipher-wal" : "plain-wal", !encrypted);
  need(number(db, "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH '\xD1\x91\xD0\xB6\xD0\xB8\xD0\xBA'") == 1,
       "Unicode FTS5 search");
  sql(db, "BEGIN IMMEDIATE; ALTER TABLE messages ADD COLUMN note TEXT;"
          "UPDATE messages SET note=body; UPDATE schema_meta SET version=2; COMMIT");
  need(number(db, "SELECT version FROM schema_meta") == 2, "migration version");
  scan(encrypted ? "cipher-wal" : "plain-wal", !encrypted);
  sql(db, "VACUUM");
  scan(encrypted ? "cipher-wal" : "plain-wal", !encrypted);
  if (encrypted) scan_keyed_directory();
  need(number(db, "SELECT count(*) FROM messages WHERE note=body") == 2, "VACUUM retained rows");
  need(sqlite3_close(db) == SQLITE_OK, "close WAL DB");
  db = open_db(file, encrypted);
  need(number(db, "SELECT version FROM schema_meta") == 2, "migration reopen");
  need(number(db, "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH '\xD1\x91\xD0\xB6\xD0\xB8\xD0\xBA'") == 1,
       "FTS reopen");
  need(sqlite3_close(db) == SQLITE_OK, "close reopened WAL DB");
  scan(encrypted ? "cipher-wal" : "plain-wal", !encrypted);
}
static void qualify_rollback(bool encrypted) {
  const char *file = encrypted ? "cipher-rollback.db" : "plain-rollback.db";
  sqlite3 *db = open_db(file, encrypted);
  sql(db, "PRAGMA journal_mode=PERSIST; PRAGMA synchronous=EXTRA; PRAGMA temp_store=MEMORY;"
          "CREATE TABLE items(id INTEGER PRIMARY KEY, slot INTEGER UNIQUE, body TEXT NOT NULL)");
  need(number(db, "PRAGMA synchronous") == 3, "rollback synchronous EXTRA");
  put(db, "INSERT INTO items(slot,body) VALUES(1,?)", marker);
  sql(db, "BEGIN IMMEDIATE; UPDATE items SET body='temporary',slot=2 WHERE id=1");
  if (!encrypted) {
    need(contains("plain-rollback.db"), "plaintext rollback control DB marker");
    need(contains("plain-rollback.db-journal"), "plaintext rollback control live journal marker");
    puts("PASS named plaintext rollback controls: DB and live journal contain marker");
  }
  scan(encrypted ? "cipher-rollback" : "plain-rollback", !encrypted);
  sql(db, "ROLLBACK");
  need(number(db, "SELECT count(*) FROM items WHERE slot=1") == 1, "rollback original row");
  sql(db, "BEGIN IMMEDIATE");
  char large[8193];
  memset(large, 'q', sizeof(large) - 1); large[sizeof(large) - 1] = 0;
  memcpy(large, marker, sizeof(marker) - 1);
  for (int i = 2; i <= 192; ++i) put(db, "INSERT INTO items(body) VALUES(?)", large);
  sql(db, "COMMIT");
  int rc = sqlite3_exec(db, "UPDATE items SET body='changed',slot=CASE WHEN id=192 THEN 1 ELSE slot END", NULL, NULL, NULL);
  need(rc == SQLITE_CONSTRAINT, "large statement unique conflict");
  need(number(db, "SELECT count(*) FROM items WHERE body='changed'") == 0, "statement rollback");
  scan(encrypted ? "cipher-rollback" : "plain-rollback", !encrypted);
  if (encrypted) scan_keyed_directory();
  need(sqlite3_close(db) == SQLITE_OK, "close rollback DB");
  scan(encrypted ? "cipher-rollback" : "plain-rollback", !encrypted);
}
int main(void) {
  need(RAND_bytes(key, sizeof(key)) == 1, "synthetic key generation");
  sqlite3 *check = open_db("cipher-check.db", true);
  need(strcmp(sqlite3_libversion(), "3.54.1") == 0, "SQLite 3.54.1 baseline");
  need(sqlite3_compileoption_used("HAS_CODEC") && sqlite3_compileoption_used("ENABLE_FTS5") &&
       sqlite3_compileoption_used("TEMP_STORE=3") && sqlite3_compileoption_used("STMTJRNL_SPILL=-1"), "compiled policy");
  need(number(check, "PRAGMA cipher_status") == 1, "cipher active");
  text_value(check, "PRAGMA cipher_version", "4.20.0 community");
  text_value(check, "PRAGMA cipher_provider", "openssl");
  text_value(check, "PRAGMA cipher_provider_version", "OpenSSL 3.5.9 ");
  need(strncmp(OpenSSL_version(OPENSSL_VERSION), "OpenSSL 3.5.9 ", 14) == 0, "linked OpenSSL provider");
  need(sqlite3_close(check) == SQLITE_OK, "close check DB");
  qualify_wal(false); qualify_wal(true);
  qualify_rollback(false); qualify_rollback(true);
  OPENSSL_cleanse(key, sizeof(key));
  puts("PASS SQLCipher engine qualification (synthetic Linux filesystem)");
  return 0;
}
