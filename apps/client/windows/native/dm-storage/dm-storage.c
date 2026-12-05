#include <windows.h>
#include <node_api.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

enum {
    storage_key_bytes = 32,
    record_key_limit = 512,
    record_blob_limit = 1024 * 1024,
    inbox_namespace_length = 8,
    inbox_profile_length = 64,
    inbox_sender_prefix_length = inbox_namespace_length + inbox_profile_length + 1,
    inbox_prefix_length = inbox_namespace_length + 2 * (inbox_profile_length + 1),
    inbox_page_limit = 41,
    inbox_peer_page_limit = 40,
    inbox_history_value_length = 32,
    inbox_sequence_length = 16,
    inbox_legacy_value_limit = 64 * 1024,
    bookmark_namespace_length = sizeof("bookmark.") - 1,
    bookmark_prefix_length = bookmark_namespace_length + 2 * (inbox_profile_length + 1),
    timeline_namespace_length = sizeof("timeline.") - 1,
    timeline_prefix_length = timeline_namespace_length + 2 * (inbox_profile_length + 1),
    windows_path_limit = 32767,
    // Include room for SQLite sidecars and the terminating NUL.
    sqlite_path_suffix = sizeof("-journal"),
    extended_prefix_length = 4,
    input_path_limit = windows_path_limit - extended_prefix_length - sqlite_path_suffix,
    sqlite_path_byte_limit = windows_path_limit * sizeof(wchar_t) - sqlite_path_suffix,
};

enum open_mode { open_invalid, open_initialize, open_existing, open_verify };
enum inbox_row_kind { inbox_recent, inbox_legacy, inbox_bookmark, conversation_timeline };

typedef struct {
    sqlite3 *db;
    sqlite3_stmt *get_record;
} storage_handle;

static const napi_type_tag storage_tag = { UINT64_C(0x53b9d057729e4628), UINT64_C(0xafaac46b9703fd42) };
static const char schema[] =
    "CREATE TABLE dm_storage_records ("
    "record_key TEXT PRIMARY KEY NOT NULL CHECK(length(record_key) BETWEEN 1 AND 512), "
    "value BLOB NOT NULL CHECK(length(value) <= 1048576)) STRICT, WITHOUT ROWID";
static const int application_id = 0x5054444d;
static const int schema_version = 1;
static SRWLOCK database_lifecycle = SRWLOCK_INIT;
static size_t live_databases = 0;

static napi_value fail(napi_env env, const char *code, const char *message) {
    napi_throw_error(env, code, message);
    return NULL;
}

static napi_value invalid(napi_env env) {
    return fail(env, "DM_STORAGE_NATIVE_INVALID", "Invalid messenger storage operation");
}

static napi_value invalid_state(napi_env env) {
    return fail(env, "DM_STORAGE_NATIVE_STATE", "Invalid messenger storage transaction state");
}

static napi_value database_error(napi_env env) {
    return fail(env, "DM_STORAGE_NATIVE_RECOVERY_REQUIRED", "Messenger storage could not complete the database operation");
}

static napi_value undefined(napi_env env) {
    napi_value result = NULL;
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static bool arguments(napi_env env, napi_callback_info callback, size_t expected, napi_value *values, napi_value *receiver) {
    size_t argc = expected + 1;
    return napi_get_cb_info(env, callback, &argc, values, receiver, NULL) == napi_ok && argc == expected;
}

static storage_handle *unwrap(napi_env env, napi_value receiver) {
    storage_handle *handle = NULL;
    bool matches = false;
    if (napi_check_object_type_tag(env, receiver, &storage_tag, &matches) != napi_ok || !matches ||
        napi_unwrap(env, receiver, (void **) &handle) != napi_ok) return NULL;
    return handle;
}

static bool record_key(napi_env env, napi_value value, char encoded[record_key_limit + 1], int *length) {
    size_t bytes = 0;
    if (napi_get_value_string_utf8(env, value, encoded, record_key_limit + 1, &bytes) != napi_ok ||
        bytes == 0 || bytes > record_key_limit) return false;
    size_t full = 0;
    if (napi_get_value_string_utf8(env, value, NULL, 0, &full) != napi_ok || full != bytes) return false;
    for (size_t i = 0; i < bytes; i++) {
        const unsigned char c = encoded[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == ':' || c == '_' || c == '-')) return false;
    }
    *length = (int) bytes;
    return true;
}

static bool absolute_windows_path(const wchar_t *path, size_t length) {
    if (length < 4 || path[length - 1] == L'.' || path[length - 1] == L' ') return false;
    const wchar_t drive = path[0];
    const wchar_t root[] = { drive, L':', L'\\', L'\0' };
    if (!((drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z')) ||
        path[1] != L':' || (path[2] != L'\\' && path[2] != L'/') || GetDriveTypeW(root) != DRIVE_FIXED) return false;
    for (size_t i = 3; i < length; i++) {
        if (path[i] < L' ' || wcschr(L":<>|\"?*", path[i])) return false;
        if ((path[i] == L'\\' || path[i] == L'/') && (path[i - 1] == L'.' || path[i - 1] == L' ')) return false;
    }
    return true;
}

static wchar_t *windows_path(napi_env env, napi_value input) {
    size_t length = 0;
    if (napi_get_value_string_utf16(env, input, NULL, 0, &length) != napi_ok ||
        length == 0 || length > input_path_limit) return NULL;
    wchar_t *result = calloc(length + extended_prefix_length + 1, sizeof(*result));
    if (!result) return NULL;
    size_t copied = 0;
    if (napi_get_value_string_utf16(env, input, (char16_t *) result, length + 1, &copied) != napi_ok ||
        copied != length || wcslen(result) != length || !absolute_windows_path(result, length)) {
        free(result);
        return NULL;
    }
    // The internal extended Win32 path needs normalized separators. Validate
    // the public drive path before inserting any namespace prefix.
    result[2] = L'\\';
    size_t normalized = 3;
    for (size_t i = normalized; i < length; ++i) {
        const wchar_t current = result[i] == L'/' ? L'\\' : result[i];
        if (current != L'\\' || result[normalized - 1] != L'\\') result[normalized++] = current;
    }
    result[normalized] = L'\0';
    if (normalized + sqlite_path_suffix >= MAX_PATH) {
        wmemmove(result + extended_prefix_length, result, normalized + 1);
        wmemcpy(result, L"\\\\?\\", extended_prefix_length);
    }
    return result;
}

static char *utf8_path(const wchar_t *path) {
    const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, NULL, 0, NULL, NULL);
    if (length <= 0 || length > sqlite_path_byte_limit) return NULL;
    char *result = malloc((size_t) length);
    if (!result) return NULL;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, result, length, NULL, NULL) != length) {
        free(result);
        return NULL;
    }
    return result;
}

static enum open_mode storage_mode(napi_env env, napi_value input) {
    char mode[12];
    size_t length = 0;
    if (napi_get_value_string_utf8(env, input, mode, sizeof(mode), &length) != napi_ok || length != strlen(mode)) return open_invalid;
    if (length == 10 && strcmp(mode, "initialize") == 0) return open_initialize;
    if (length == 4 && strcmp(mode, "open") == 0) return open_existing;
    if (length == 6 && strcmp(mode, "verify") == 0) return open_verify;
    return open_invalid;
}

static bool prepare_file(const wchar_t *path, enum open_mode mode) {
    if (mode == open_initialize) {
        // Do not let SQLite turn an absent target into an unprovisioned database
        // or open an existing one in initialize mode. Retain a failed attempt
        // for the caller's recovery flow once this exclusive create succeeds.
        HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        return file != INVALID_HANDLE_VALUE && CloseHandle(file);
    }
    const DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}

static int apply_storage_key(sqlite3 *db, const unsigned char key[storage_key_bytes]) {
    static const unsigned char digits[] = "0123456789abcdef";
    unsigned char raw[3 + 2 * storage_key_bytes] = { 'x', '\'' };
    for (size_t i = 0; i < storage_key_bytes; i++) {
        raw[2 + 2 * i] = digits[key[i] >> 4];
        raw[3 + 2 * i] = digits[key[i] & 15];
    }
    raw[sizeof(raw) - 1] = '\'';
    const int rc = sqlite3_key_v2(db, "main", raw, sizeof(raw));
    SecureZeroMemory(raw, sizeof(raw));
    return rc;
}

static bool integer_matches(sqlite3 *db, const char *sql, int expected) {
    sqlite3_stmt *statement = NULL;
    bool valid = sqlite3_prepare_v2(db, sql, -1, &statement, NULL) == SQLITE_OK &&
        sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_type(statement, 0) == SQLITE_INTEGER &&
        sqlite3_column_int(statement, 0) == expected && sqlite3_step(statement) == SQLITE_DONE;
    return sqlite3_finalize(statement) == SQLITE_OK && valid;
}

static bool text_value_matches(sqlite3 *db, const char *sql, const char *expected, bool version_suffix) {
    sqlite3_stmt *statement = NULL;
    bool valid = false;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW &&
        sqlite3_column_type(statement, 0) == SQLITE_TEXT) {
        const unsigned char *text = sqlite3_column_text(statement, 0);
        const size_t actual_length = (size_t) sqlite3_column_bytes(statement, 0);
        const size_t expected_length = strlen(expected);
        valid = text && (actual_length == expected_length ||
            (version_suffix && actual_length > expected_length && text[expected_length] == ' ')) &&
            memcmp(text, expected, expected_length) == 0 && sqlite3_step(statement) == SQLITE_DONE;
    }
    return sqlite3_finalize(statement) == SQLITE_OK && valid;
}

static bool text_matches(sqlite3 *db, const char *sql, const char *expected) {
    return text_value_matches(db, sql, expected, false);
}

static bool exact_schema(sqlite3 *db) {
    return integer_matches(db, "PRAGMA application_id", application_id) &&
        integer_matches(db, "PRAGMA user_version", schema_version) &&
        integer_matches(db, "SELECT count(*) FROM sqlite_schema", 1) &&
        text_matches(db, "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'dm_storage_records'", schema);
}

static bool writable_settings(sqlite3 *db) {
    return text_matches(db, "PRAGMA journal_mode=WAL", "wal") &&
        sqlite3_exec(db, "PRAGMA synchronous=FULL", NULL, NULL, NULL) == SQLITE_OK &&
        integer_matches(db, "PRAGMA synchronous", 2);
}

static bool initialize_schema(sqlite3 *db) {
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return false;
    if (sqlite3_exec(db, schema, NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_exec(db, "PRAGMA application_id=0x5054444d; PRAGMA user_version=1", NULL, NULL, NULL) == SQLITE_OK &&
        exact_schema(db) && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) return true;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return false;
}

static bool secure_settings(sqlite3 *db) {
    return sqlite3_compileoption_used("TEMP_STORE=3") && sqlite3_compileoption_used("STMTJRNL_SPILL=-1") &&
        sqlite3_exec(db, "PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON; PRAGMA mmap_size=0", NULL, NULL, NULL) == SQLITE_OK &&
        integer_matches(db, "PRAGMA temp_store", 2) && integer_matches(db, "PRAGMA secure_delete", 1) &&
        integer_matches(db, "PRAGMA mmap_size", 0) && text_matches(db, "PRAGMA cipher_memory_security", "1");
}

static int open_database(sqlite3 **db, const char *path, enum open_mode mode, const unsigned char key[storage_key_bytes],
    bool first_database) {
    const int flags = (mode == open_verify ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE) |
        SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_NOFOLLOW;
    int rc = sqlite3_open_v2(path, db, flags, "win32-longpath");
    if (rc != SQLITE_OK) return rc;
    if (sqlite3_db_readonly(*db, "main") != (mode == open_verify ? 1 : 0)) return SQLITE_CANTOPEN;
    // The SQLCipher memory-security setting is library-wide. Set it before any
    // handle can run a record operation, then verify it on every open.
    if (first_database && sqlite3_exec(*db, "PRAGMA cipher_memory_security=ON", NULL, NULL, NULL) != SQLITE_OK)
        return SQLITE_MISMATCH;
    rc = apply_storage_key(*db, key);
    if (rc != SQLITE_OK) return rc;
    if (!text_matches(*db, "PRAGMA cipher_version", "4.20.0 community") ||
        !text_matches(*db, "PRAGMA cipher_provider", "openssl") ||
        !text_value_matches(*db, "PRAGMA cipher_provider_version", "OpenSSL 3.5.9", true) ||
        !text_matches(*db, "PRAGMA cipher_status", "1") ||
        !text_matches(*db, "PRAGMA cipher_use_hmac", "1") || !secure_settings(*db)) return SQLITE_MISMATCH;
    if (sqlite3_busy_timeout(*db, 200) != SQLITE_OK ||
        sqlite3_db_config(*db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) != SQLITE_OK ||
        sqlite3_db_config(*db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) != SQLITE_OK) return SQLITE_ERROR;
    sqlite3_limit(*db, SQLITE_LIMIT_LENGTH, record_blob_limit + record_key_limit + 4096);
    if (mode == open_initialize) return writable_settings(*db) && initialize_schema(*db) ? SQLITE_OK : SQLITE_ERROR;
    if (!exact_schema(*db)) return SQLITE_CORRUPT;
    return mode == open_verify || writable_settings(*db) ? SQLITE_OK : SQLITE_ERROR;
}

// Call with database_lifecycle held. The addon privately links SQLite, and
// its synchronous record methods retain their own counted handle throughout
// each operation. Strict close keeps a busy handle counted until it closes.
static int close_database_locked(sqlite3 **db) {
    if (*db) {
        const int rc = sqlite3_close(*db);
        if (rc != SQLITE_OK) return rc;
        *db = NULL;
        --live_databases;
    }
    return live_databases == 0 ? sqlite3_shutdown() : SQLITE_OK;
}

static int release_database(sqlite3 **db) {
    if (!*db) return SQLITE_OK;
    AcquireSRWLockExclusive(&database_lifecycle);
    const int rc = close_database_locked(db);
    ReleaseSRWLockExclusive(&database_lifecycle);
    return rc;
}

static int open_managed_database(sqlite3 **db, const char *path, enum open_mode mode,
    const unsigned char key[storage_key_bytes]) {
    AcquireSRWLockExclusive(&database_lifecycle);
    int rc = open_database(db, path, mode, key, live_databases == 0);
    if (*db) ++live_databases;
    if (rc != SQLITE_OK || mode == open_verify) {
        const int closed = close_database_locked(db);
        if (rc == SQLITE_OK) rc = closed;
    }
    ReleaseSRWLockExclusive(&database_lifecycle);
    return rc;
}

static bool in_transaction(storage_handle *handle) {
    return handle && handle->db && !sqlite3_get_autocommit(handle->db);
}

static napi_value begin(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    if (!arguments(env, callback, 0, values, &receiver)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!handle || !handle->db || in_transaction(handle)) return invalid_state(env);
    return sqlite3_exec(handle->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK ? undefined(env) : database_error(env);
}

static napi_value commit(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    if (!arguments(env, callback, 0, values, &receiver)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);
    return sqlite3_exec(handle->db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK ? undefined(env) : database_error(env);
}

static napi_value rollback(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    if (!arguments(env, callback, 0, values, &receiver)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!handle || !handle->db) return invalid_state(env);
    if (!in_transaction(handle)) return undefined(env);
    return sqlite3_exec(handle->db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK ? undefined(env) : database_error(env);
}

static int prepare_record(sqlite3 *db, const char *sql, const char *key, int length, sqlite3_stmt **statement) {
    int rc = sqlite3_prepare_v2(db, sql, -1, statement, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(*statement, 1, key, length, SQLITE_TRANSIENT);
    return rc;
}

static int release_handle(storage_handle *handle) {
    const int finalized = sqlite3_finalize(handle->get_record);
    handle->get_record = NULL;
    const int closed = release_database(&handle->db);
    return finalized == SQLITE_OK ? closed : finalized;
}

static napi_value get(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char key[record_key_limit + 1];
    int length;
    if (!arguments(env, callback, 1, values, &receiver) || !record_key(env, values[0], key, &length)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);
    if (!handle->get_record &&
        sqlite3_prepare_v3(handle->db, "SELECT value FROM dm_storage_records WHERE record_key = ?", -1,
                           SQLITE_PREPARE_PERSISTENT, &handle->get_record, NULL) != SQLITE_OK) return database_error(env);
    sqlite3_stmt *statement = handle->get_record;
    int rc = sqlite3_bind_text(statement, 1, key, length, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_step(statement);
    napi_value result = NULL;
    if (rc == SQLITE_DONE) {
        if (napi_get_null(env, &result) != napi_ok) result = NULL;
    } else if (rc == SQLITE_ROW && sqlite3_column_type(statement, 0) == SQLITE_BLOB) {
        const int size = sqlite3_column_bytes(statement, 0);
        const void *data = sqlite3_column_blob(statement, 0);
        if (size >= 0 && size <= record_blob_limit && (size == 0 || data) &&
            napi_create_buffer_copy(env, (size_t) size, size == 0 ? "" : data, NULL, &result) != napi_ok) result = NULL;
    }
    const int reset = sqlite3_reset(statement);
    const int cleared = sqlite3_clear_bindings(statement);
    if (cleared != SQLITE_OK) {
        sqlite3_finalize(statement);
        handle->get_record = NULL;
    }
    if (reset != SQLITE_OK || cleared != SQLITE_OK || !result) return database_error(env);
    return result;
}

static bool inbox_digits(const char *value, size_t length, bool hexadecimal) {
    for (size_t i = 0; i < length; i++) {
        const char c = value[i];
        if (!(c >= '0' && c <= '9') && !(hexadecimal && c >= 'a' && c <= 'f')) return false;
    }
    return true;
}

static bool inbox_row(napi_env env, sqlite3_stmt *statement, const char *prefix, int prefix_length,
                      enum inbox_row_kind kind, napi_value result, uint32_t index) {
    if (sqlite3_column_type(statement, 0) != SQLITE_TEXT ||
        sqlite3_column_type(statement, 1) != SQLITE_BLOB) return false;
    const char *key = (const char *) sqlite3_column_text(statement, 0);
    const bool hexadecimal = kind == inbox_legacy || kind == inbox_bookmark;
    const int suffix_length = hexadecimal ? inbox_profile_length : inbox_sequence_length;
    const int size = sqlite3_column_bytes(statement, 1);
    if (!key || sqlite3_column_bytes(statement, 0) != prefix_length + suffix_length ||
        memcmp(key, prefix, prefix_length) != 0 || !inbox_digits(key + prefix_length, suffix_length, hexadecimal) ||
        (kind == inbox_recent && size != inbox_history_value_length) ||
        (kind == conversation_timeline && size != 1 + inbox_history_value_length) ||
        (kind == inbox_legacy && (size < 0 || size > inbox_legacy_value_limit)) ||
        (kind == inbox_bookmark && size != 1)) return false;

    const void *data = size == 0 ? "" : sqlite3_column_blob(statement, 1);
    if (!data || (kind == inbox_bookmark && *(const unsigned char *) data != 1)) return false;
    napi_value row, suffix, buffer;
    return napi_create_array_with_length(env, 2, &row) == napi_ok &&
        napi_create_string_utf8(env, key + prefix_length, suffix_length, &suffix) == napi_ok &&
        napi_create_buffer_copy(env, (size_t) size, data, NULL, &buffer) == napi_ok &&
        napi_set_element(env, row, 0, suffix) == napi_ok &&
        napi_set_element(env, row, 1, buffer) == napi_ok &&
        napi_set_element(env, result, index, row) == napi_ok;
}

static napi_value list_inbox_range(napi_env env, napi_value receiver, const char *prefix, int prefix_length,
                                   const char *before, size_t before_length, int limit, enum inbox_row_kind kind) {
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);

    char upper[record_key_limit];
    memcpy(upper, prefix, prefix_length);
    if (before_length != 0) {
        memcpy(upper + prefix_length, before, before_length);
    } else {
        upper[prefix_length - 1] = '/';
    }

    static const char query[] =
        "SELECT record_key, value FROM dm_storage_records "
        "WHERE record_key COLLATE BINARY >= ?1 AND record_key COLLATE BINARY < ?2 "
        "ORDER BY record_key COLLATE BINARY DESC LIMIT ?3";
    sqlite3_stmt *statement = NULL;
    napi_value result;
    if (napi_create_array(env, &result) != napi_ok) return database_error(env);
    int rc = prepare_record(handle->db, query, prefix, prefix_length, &statement);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 2, upper, prefix_length + (int) before_length, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(statement, 3, limit);
    if (rc == SQLITE_OK) {
        uint32_t index = 0;
        while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
            if (!inbox_row(env, statement, prefix, prefix_length, kind, result, index++)) break;
        }
    }
    if (sqlite3_finalize(statement) != SQLITE_OK || rc != SQLITE_DONE) return database_error(env);
    return result;
}

static napi_value list_inbox(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char prefix[record_key_limit + 1], before[inbox_profile_length + 1];
    int prefix_length;
    size_t before_length, copied;
    double limit;
    const int first_separator = inbox_namespace_length + inbox_profile_length;
    if (!arguments(env, callback, 3, values, &receiver) ||
        !record_key(env, values[0], prefix, &prefix_length) || prefix_length != inbox_prefix_length ||
        prefix[first_separator] != '.' || prefix[inbox_prefix_length - 1] != '.' ||
        !inbox_digits(prefix + inbox_namespace_length, inbox_profile_length, true) ||
        !inbox_digits(prefix + first_separator + 1, inbox_profile_length, true)) return invalid(env);
    const bool legacy = memcmp(prefix, "message.", inbox_namespace_length) == 0;
    if ((!legacy && memcmp(prefix, "history.", inbox_namespace_length) != 0) ||
        napi_get_value_string_utf8(env, values[1], NULL, 0, &before_length) != napi_ok ||
        (before_length != 0 && before_length != (size_t) (legacy ? inbox_profile_length : inbox_sequence_length)) ||
        napi_get_value_string_utf8(env, values[1], before, sizeof(before), &copied) != napi_ok ||
        copied != before_length || !inbox_digits(before, before_length, legacy) ||
        napi_get_value_double(env, values[2], &limit) != napi_ok || !(limit >= 1 && limit <= inbox_page_limit) ||
        limit != (int) limit) return invalid(env);
    return list_inbox_range(env, receiver, prefix, prefix_length, before, before_length, (int) limit,
        legacy ? inbox_legacy : inbox_recent);
}

static bool profile_component(napi_env env, napi_value value, char encoded[inbox_profile_length + 1],
                          size_t *length, bool allow_empty) {
    size_t copied;
    return napi_get_value_string_utf8(env, value, NULL, 0, length) == napi_ok &&
        (*length == inbox_profile_length || (allow_empty && *length == 0)) &&
        napi_get_value_string_utf8(env, value, encoded, inbox_profile_length + 1, &copied) == napi_ok &&
        copied == *length && inbox_digits(encoded, copied, true);
}

static napi_value list_conversation_timeline(napi_env env, napi_callback_info callback) {
    napi_value values[5], receiver;
    char owner[inbox_profile_length + 1], peer[inbox_profile_length + 1], before[inbox_sequence_length + 1];
    size_t length, before_length, copied;
    double limit;
    if (!arguments(env, callback, 4, values, &receiver) ||
        !profile_component(env, values[0], owner, &length, false) ||
        !profile_component(env, values[1], peer, &length, false) ||
        memcmp(owner, peer, inbox_profile_length) == 0 ||
        napi_get_value_string_utf8(env, values[2], NULL, 0, &before_length) != napi_ok ||
        (before_length != 0 && before_length != inbox_sequence_length) ||
        napi_get_value_string_utf8(env, values[2], before, sizeof(before), &copied) != napi_ok ||
        copied != before_length || !inbox_digits(before, before_length, false) ||
        napi_get_value_double(env, values[3], &limit) != napi_ok || !(limit >= 1 && limit <= inbox_page_limit) ||
        limit != (int) limit) return invalid(env);

    char prefix[timeline_prefix_length];
    const int peer_offset = timeline_namespace_length + inbox_profile_length + 1;
    memcpy(prefix, "timeline.", timeline_namespace_length);
    memcpy(prefix + timeline_namespace_length, owner, inbox_profile_length);
    prefix[peer_offset - 1] = '.';
    memcpy(prefix + peer_offset, peer, inbox_profile_length);
    prefix[timeline_prefix_length - 1] = '.';
    return list_inbox_range(env, receiver, prefix, sizeof(prefix), before, before_length, (int) limit, conversation_timeline);
}

static napi_value list_bookmarks(napi_env env, napi_callback_info callback, const char *name) {
    napi_value values[5], receiver;
    char owner[inbox_profile_length + 1], peer[inbox_profile_length + 1], before[inbox_profile_length + 1];
    size_t length, before_length;
    double limit;
    if (!arguments(env, callback, 4, values, &receiver) ||
        !profile_component(env, values[0], owner, &length, false) ||
        !profile_component(env, values[1], peer, &length, false) ||
        memcmp(owner, peer, inbox_profile_length) == 0 ||
        !profile_component(env, values[2], before, &before_length, true) ||
        napi_get_value_double(env, values[3], &limit) != napi_ok || !(limit >= 1 && limit <= inbox_page_limit) ||
        limit != (int) limit) return invalid(env);

    char prefix[bookmark_prefix_length];
    const int peer_offset = bookmark_namespace_length + inbox_profile_length + 1;
    memcpy(prefix, name, bookmark_namespace_length);
    memcpy(prefix + bookmark_namespace_length, owner, inbox_profile_length);
    prefix[peer_offset - 1] = '.';
    memcpy(prefix + peer_offset, peer, inbox_profile_length);
    prefix[bookmark_prefix_length - 1] = '.';
    return list_inbox_range(env, receiver, prefix, sizeof(prefix), before, before_length, (int) limit, inbox_bookmark);
}

static napi_value list_inbox_bookmarks(napi_env env, napi_callback_info callback) {
    return list_bookmarks(env, callback, "bookmark.");
}

static napi_value list_outbox_bookmarks(napi_env env, napi_callback_info callback) {
    return list_bookmarks(env, callback, "outmarks.");
}

static napi_value count_incoming_unread(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char owner[inbox_profile_length + 1], peer[inbox_profile_length + 1];
    size_t length;
    double after;
    const sqlite3_int64 max_sequence = INT64_C(9007199254740991);
    if (!arguments(env, callback, 3, values, &receiver) ||
        !profile_component(env, values[0], owner, &length, false) ||
        !profile_component(env, values[1], peer, &length, false) ||
        memcmp(owner, peer, inbox_profile_length) == 0 ||
        napi_get_value_double(env, values[2], &after) != napi_ok ||
        !(after >= 0 && after <= (double) max_sequence) || after != (sqlite3_int64) after) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);

    char lower[inbox_prefix_length + inbox_sequence_length], upper[inbox_prefix_length];
    memcpy(lower, "history.", inbox_namespace_length);
    memcpy(lower + inbox_namespace_length, owner, inbox_profile_length);
    lower[inbox_sender_prefix_length - 1] = '.';
    memcpy(lower + inbox_sender_prefix_length, peer, inbox_profile_length);
    lower[inbox_prefix_length - 1] = '.';
    memcpy(upper, lower, sizeof(upper));
    upper[inbox_prefix_length - 1] = '/';

    sqlite3_int64 sequence = (sqlite3_int64) after;
    for (size_t end = sizeof(lower); end > inbox_prefix_length; sequence /= 10)
        lower[--end] = (char) ('0' + sequence % 10);

    static const char tombstone_namespace[] = "history-deleted.";
    char tombstone_prefix[sizeof(tombstone_namespace) - 1 + inbox_prefix_length - inbox_namespace_length];
    memcpy(tombstone_prefix, tombstone_namespace, sizeof(tombstone_namespace) - 1);
    memcpy(tombstone_prefix + sizeof(tombstone_namespace) - 1, lower + inbox_namespace_length,
        inbox_prefix_length - inbox_namespace_length);

    // The range uses the existing key order. Check matching records even when a
    // tombstone is present so malformed data cannot silently undercount unread.
    static const char query[] =
        "SELECT count(*) FILTER (WHERE deleted.record_key IS NULL), "
        "min(CAST(substr(inbox.record_key,-16) AS INTEGER)) FILTER (WHERE deleted.record_key IS NULL), "
        "coalesce(max(length(CAST(inbox.record_key AS BLOB)) <> ?4 "
        "OR length(substr(inbox.record_key,-16)) <> 16 OR substr(inbox.record_key,-16) GLOB '*[^0-9]*' "
        "OR CAST(substr(inbox.record_key,-16) AS INTEGER) > ?6 OR length(inbox.value) <> ?5 "
        "OR (deleted.record_key IS NOT NULL AND length(deleted.value) <> ?5)), 0) "
        "FROM dm_storage_records AS inbox LEFT JOIN dm_storage_records AS deleted "
        "ON deleted.record_key = ?3 || CASE WHEN length(inbox.value) = ?5 THEN lower(hex(inbox.value)) END "
        "WHERE inbox.record_key COLLATE BINARY > ?1 AND inbox.record_key COLLATE BINARY < ?2";
    sqlite3_stmt *statement = NULL;
    int rc = prepare_record(handle->db, query, lower, sizeof(lower), &statement);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 2, upper, sizeof(upper), SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 3, tombstone_prefix, sizeof(tombstone_prefix), SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(statement, 4, sizeof(lower));
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(statement, 5, inbox_history_value_length);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(statement, 6, max_sequence);
    if (rc == SQLITE_OK) rc = sqlite3_step(statement);

    sqlite3_int64 count = -1, first = 0;
    if (rc == SQLITE_ROW && sqlite3_column_type(statement, 0) == SQLITE_INTEGER && sqlite3_column_int(statement, 2) == 0) {
        count = sqlite3_column_int64(statement, 0);
        if (sqlite3_column_type(statement, 1) == SQLITE_INTEGER) first = sqlite3_column_int64(statement, 1);
        rc = sqlite3_step(statement);
    }
    if (sqlite3_finalize(statement) != SQLITE_OK || rc != SQLITE_DONE || count < 0 || count > max_sequence ||
        (count == 0 ? first != 0 : first <= (sqlite3_int64) after || first > max_sequence)) return database_error(env);

    napi_value result, unread, first_sequence;
    const napi_status first_status = count > 0 ? napi_create_double(env, (double) first, &first_sequence)
        : napi_get_null(env, &first_sequence);
    if (first_status != napi_ok || napi_create_double(env, (double) count, &unread) != napi_ok ||
        napi_create_object(env, &result) != napi_ok || napi_set_named_property(env, result, "count", unread) != napi_ok ||
        napi_set_named_property(env, result, "firstSequence", first_sequence) != napi_ok) return database_error(env);
    return result;
}

static int seek_inbox_key(sqlite3_stmt *statement, const char *lower, int lower_length,
                          const char *upper, int upper_length, char *sender) {
    int rc = sqlite3_bind_text(statement, 1, lower, lower_length, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 2, upper, upper_length, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_step(statement);
    if (rc == SQLITE_ROW) {
        const char *key = sqlite3_column_type(statement, 0) == SQLITE_TEXT
            ? (const char *) sqlite3_column_text(statement, 0) : NULL;
        if (!key || sqlite3_column_bytes(statement, 0) != inbox_prefix_length + inbox_profile_length ||
            memcmp(key, lower, lower_length) != 0 ||
            key[inbox_sender_prefix_length - 1] != '.' || key[inbox_prefix_length - 1] != '.' ||
            !inbox_digits(key + inbox_namespace_length, inbox_profile_length, true) ||
            !inbox_digits(key + inbox_sender_prefix_length, inbox_profile_length, true) ||
            !inbox_digits(key + inbox_prefix_length, inbox_profile_length, true)) {
            rc = SQLITE_CORRUPT;
        } else if (sender) {
            memcpy(sender, key + inbox_namespace_length, inbox_profile_length);
        }
    }
    const int reset = sqlite3_reset(statement);
    return reset == SQLITE_OK ? rc : reset;
}

static napi_value list_inbox_peers(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char profile[inbox_profile_length + 1], sender[inbox_profile_length + 1];
    size_t profile_length, before_length;
    double limit;
    if (!arguments(env, callback, 3, values, &receiver) ||
        !profile_component(env, values[0], profile, &profile_length, false) ||
        !profile_component(env, values[1], sender, &before_length, true) ||
        napi_get_value_double(env, values[2], &limit) != napi_ok || !(limit >= 1 && limit <= inbox_peer_page_limit) ||
        limit != (int) limit) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);

    static const char message_prefix[] = "message.";
    static const char query[] =
        "SELECT record_key FROM dm_storage_records "
        "WHERE record_key COLLATE BINARY >= ?1 AND record_key COLLATE BINARY < ?2 "
        "ORDER BY record_key COLLATE BINARY DESC LIMIT 1";
    char upper[inbox_sender_prefix_length] = "message/";
    char pair[inbox_prefix_length], pair_upper[inbox_prefix_length];
    int upper_length = inbox_namespace_length;
    if (before_length != 0) {
        memcpy(upper, message_prefix, inbox_namespace_length);
        memcpy(upper + inbox_namespace_length, sender, inbox_profile_length);
        upper[inbox_sender_prefix_length - 1] = '.';
        upper_length = inbox_sender_prefix_length;
    }

    napi_value peers;
    if (napi_create_array(env, &peers) != napi_ok) return database_error(env);
    sqlite3_stmt *statement = NULL;
    int rc = sqlite3_prepare_v2(handle->db, query, -1, &statement, NULL);
    int scanned = 0;
    uint32_t matched = 0;
    while (rc == SQLITE_OK && scanned < (int) limit) {
        rc = seek_inbox_key(statement, message_prefix, inbox_namespace_length, upper, upper_length, sender);
        if (rc != SQLITE_ROW) break;
        scanned++;

        // Seek below the whole sender range for the next candidate.
        memcpy(upper, message_prefix, inbox_namespace_length);
        memcpy(upper + inbox_namespace_length, sender, inbox_profile_length);
        upper[inbox_sender_prefix_length - 1] = '.';
        upper_length = inbox_sender_prefix_length;
        memcpy(pair, upper, inbox_sender_prefix_length);
        memcpy(pair + inbox_sender_prefix_length, profile, profile_length);
        pair[inbox_prefix_length - 1] = '.';
        memcpy(pair_upper, pair, inbox_prefix_length);
        pair_upper[inbox_prefix_length - 1] = '/';
        rc = seek_inbox_key(statement, pair, inbox_prefix_length, pair_upper, inbox_prefix_length, NULL);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) break;
        if (rc == SQLITE_ROW) {
            napi_value peer;
            if (napi_create_string_utf8(env, sender, inbox_profile_length, &peer) != napi_ok ||
                napi_set_element(env, peers, matched++, peer) != napi_ok) {
                rc = SQLITE_ERROR;
                break;
            }
        }
        rc = SQLITE_OK;
    }
    if (sqlite3_finalize(statement) != SQLITE_OK || (rc != SQLITE_DONE && rc != SQLITE_OK)) return database_error(env);

    napi_value result, next;
    const napi_status next_status = scanned == (int) limit
        ? napi_create_string_utf8(env, sender, inbox_profile_length, &next)
        : napi_get_null(env, &next);
    if (next_status != napi_ok || napi_create_object(env, &result) != napi_ok ||
        napi_set_named_property(env, result, "peers", peers) != napi_ok ||
        napi_set_named_property(env, result, "nextBefore", next) != napi_ok) return database_error(env);
    return result;
}

static napi_value list_friends_pair_peers(napi_env env, napi_callback_info callback) {
    static const char namespace_prefix[] = "state.friends-pair.";
    enum { prefix_length = sizeof(namespace_prefix) - 1 + inbox_profile_length + 1 };
    static const char query[] =
        "SELECT record_key FROM dm_storage_records "
        "WHERE record_key COLLATE BINARY >= ?1 AND record_key COLLATE BINARY < ?2 "
        "ORDER BY record_key COLLATE BINARY DESC LIMIT ?3";
    napi_value values[4], receiver;
    char profile[inbox_profile_length + 1], before[inbox_profile_length + 1];
    size_t profile_length, before_length;
    double limit;
    if (!arguments(env, callback, 3, values, &receiver) ||
        !profile_component(env, values[0], profile, &profile_length, false) ||
        !profile_component(env, values[1], before, &before_length, true) ||
        napi_get_value_double(env, values[2], &limit) != napi_ok ||
        !(limit >= 1 && limit <= inbox_page_limit) || limit != (int) limit) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);

    char lower[prefix_length], upper[prefix_length + inbox_profile_length];
    memcpy(lower, namespace_prefix, sizeof(namespace_prefix) - 1);
    memcpy(lower + sizeof(namespace_prefix) - 1, profile, profile_length);
    lower[prefix_length - 1] = '.';
    memcpy(upper, lower, prefix_length);
    if (before_length != 0) memcpy(upper + prefix_length, before, before_length);
    else upper[prefix_length - 1] = '/';

    napi_value peers;
    if (napi_create_array(env, &peers) != napi_ok) return database_error(env);
    sqlite3_stmt *statement = NULL;
    int rc = sqlite3_prepare_v2(handle->db, query, -1, &statement, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 1, lower, prefix_length, SQLITE_STATIC);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(statement, 2, upper, prefix_length + (int) before_length, SQLITE_STATIC);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(statement, 3, (int) limit);
    if (rc == SQLITE_OK) {
        uint32_t index = 0;
        while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
            const char *key = sqlite3_column_type(statement, 0) == SQLITE_TEXT
                ? (const char *) sqlite3_column_text(statement, 0) : NULL;
            if (!key || sqlite3_column_bytes(statement, 0) != prefix_length + inbox_profile_length ||
                memcmp(key, lower, prefix_length) != 0 ||
                !inbox_digits(key + prefix_length, inbox_profile_length, true) ||
                memcmp(key + prefix_length, profile, inbox_profile_length) == 0) {
                rc = SQLITE_CORRUPT;
                break;
            }
            napi_value peer;
            if (napi_create_string_utf8(env, key + prefix_length, inbox_profile_length, &peer) != napi_ok ||
                napi_set_element(env, peers, index++, peer) != napi_ok) {
                rc = SQLITE_ERROR;
                break;
            }
        }
    }
    if (sqlite3_finalize(statement) != SQLITE_OK || rc != SQLITE_DONE) return database_error(env);
    return peers;
}

static napi_value put(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char key[record_key_limit + 1];
    int length;
    bool buffer = false, insert_only = false;
    void *data = NULL;
    size_t size = 0;
    if (!arguments(env, callback, 3, values, &receiver) || !record_key(env, values[0], key, &length) ||
        napi_is_buffer(env, values[1], &buffer) != napi_ok || !buffer ||
        napi_get_buffer_info(env, values[1], &data, &size) != napi_ok || size > record_blob_limit ||
        napi_get_value_bool(env, values[2], &insert_only) != napi_ok) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);
    sqlite3_stmt *statement = NULL;
    const char *sql = insert_only ? "INSERT INTO dm_storage_records (record_key, value) VALUES (?, ?)"
        : "INSERT INTO dm_storage_records (record_key, value) VALUES (?, ?) ON CONFLICT(record_key) DO UPDATE SET value = excluded.value";
    int rc = prepare_record(handle->db, sql, key, length, &statement);
    if (rc == SQLITE_OK) rc = size == 0 ? sqlite3_bind_zeroblob(statement, 2, 0) :
        sqlite3_bind_blob(statement, 2, data, (int) size, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_step(statement);
    const int finalized = sqlite3_finalize(statement);
    if (insert_only && (rc & 255) == SQLITE_CONSTRAINT)
        return fail(env, "DM_STORAGE_NATIVE_CONFLICT", "Messenger storage record already exists");
    return rc == SQLITE_DONE && finalized == SQLITE_OK ? undefined(env) : database_error(env);
}

static napi_value remove_record(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    char key[record_key_limit + 1];
    int length;
    if (!arguments(env, callback, 1, values, &receiver) || !record_key(env, values[0], key, &length)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!in_transaction(handle)) return invalid_state(env);
    sqlite3_stmt *statement = NULL;
    int rc = prepare_record(handle->db, "DELETE FROM dm_storage_records WHERE record_key = ?", key, length, &statement);
    if (rc == SQLITE_OK) rc = sqlite3_step(statement);
    const int finalized = sqlite3_finalize(statement);
    return rc == SQLITE_DONE && finalized == SQLITE_OK ? undefined(env) : database_error(env);
}

static napi_value close_database(napi_env env, napi_callback_info callback) {
    napi_value values[4], receiver;
    if (!arguments(env, callback, 0, values, &receiver)) return invalid(env);
    storage_handle *handle = unwrap(env, receiver);
    if (!handle) return invalid_state(env);
    return release_handle(handle) == SQLITE_OK ? undefined(env) : database_error(env);
}

static void finalize_handle(napi_env env, void *data, void *hint) {
    (void) env;
    (void) hint;
    storage_handle *handle = data;
    release_handle(handle);
    free(handle);
}

static napi_value open_storage(napi_env env, napi_callback_info callback) {
    napi_value values[4];
    if (!arguments(env, callback, 3, values, NULL)) return invalid(env);
    const enum open_mode mode = storage_mode(env, values[2]);
    bool buffer = false;
    unsigned char *key = NULL;
    size_t key_length = 0;
    if (mode == open_invalid || napi_is_buffer(env, values[1], &buffer) != napi_ok || !buffer ||
        napi_get_buffer_info(env, values[1], (void **) &key, &key_length) != napi_ok ||
        key_length != storage_key_bytes || !key) return invalid(env);
    unsigned char any = 0;
    for (size_t i = 0; i < key_length; i++) any |= key[i];
    if (!any) return invalid(env);

    wchar_t *wide = windows_path(env, values[0]);
    if (!wide) return invalid(env);
    char *path = utf8_path(wide);
    if (!path) {
        free(wide);
        return invalid(env);
    }
    const bool accessible = prepare_file(wide, mode);
    free(wide);
    sqlite3 *db = NULL;
    const int rc = accessible ? open_managed_database(&db, path, mode, key) : SQLITE_CANTOPEN;
    free(path);
    if (rc != SQLITE_OK) {
        if (rc == SQLITE_MISMATCH)
            return fail(env, "DM_STORAGE_NATIVE_UNAVAILABLE", "Required SQLCipher provider is unavailable");
        return database_error(env);
    }
    if (mode == open_verify) return undefined(env);

    storage_handle *handle = malloc(sizeof(*handle));
    if (!handle) {
        release_database(&db);
        return database_error(env);
    }
    handle->db = db;
    handle->get_record = NULL;
    const napi_property_descriptor methods[] = {
        { .utf8name = "begin", .method = begin },
        { .utf8name = "commit", .method = commit },
        { .utf8name = "rollback", .method = rollback },
        { .utf8name = "get", .method = get },
        { .utf8name = "listInbox", .method = list_inbox },
        { .utf8name = "listConversationTimeline", .method = list_conversation_timeline },
        { .utf8name = "listInboxBookmarks", .method = list_inbox_bookmarks },
        { .utf8name = "listOutboxBookmarks", .method = list_outbox_bookmarks },
        { .utf8name = "countIncomingUnread", .method = count_incoming_unread },
        { .utf8name = "listInboxPeers", .method = list_inbox_peers },
        { .utf8name = "listFriendsPairPeers", .method = list_friends_pair_peers },
        { .utf8name = "put", .method = put },
        { .utf8name = "remove", .method = remove_record },
        { .utf8name = "close", .method = close_database },
    };
    napi_value result;
    if (napi_create_object(env, &result) != napi_ok || napi_type_tag_object(env, result, &storage_tag) != napi_ok ||
        napi_define_properties(env, result, sizeof(methods) / sizeof(methods[0]), methods) != napi_ok ||
        napi_wrap(env, result, handle, finalize_handle, NULL, NULL) != napi_ok) {
        finalize_handle(env, handle, NULL);
        return database_error(env);
    }
    return result;
}

NAPI_MODULE_INIT() {
    const napi_property_descriptor method = { .utf8name = "open", .method = open_storage };
    if (napi_define_properties(env, exports, 1, &method) != napi_ok)
        return fail(env, "DM_STORAGE_NATIVE_UNAVAILABLE", "Messenger storage addon could not be loaded");
    return exports;
}
