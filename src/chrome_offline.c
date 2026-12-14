#include "bsess.h"
#include "bsess_platform.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Format evidence: Chrome 158.0.8127.88, upstream revision below.
 * Darwin: components/os_crypt/async/browser/keychain_key_provider.mm.
 * Linux v10/basic fallback remains unsupported; Darwin v10 uses OS Keychain. */
static const struct {
    int min_schema, max_schema, host_digest_schema;
    const char *revision, *tag, *salt;
    int pbkdf2_iterations;
    const char *key_reason, *cipher_error, *framing_error, *decryption_error, *encryption;
} chrome_format = {
    10, 24, 24, "0cefb18236a23db1ebb6b2bc040fbbaf8cbe759e",
#ifdef __APPLE__
    "v10", "saltysalt", 1003,
    "v10 requires an authorized unlocked macOS Keychain item; no fallback key is used.",
    "Selected Cookie cipher is not macOS v10; no basic/v11/v12/v20 or empty-key fallback is attempted",
    "Chrome macOS v10 ciphertext framing is invalid",
    "OS key was readable but macOS v10 decryption failed; check selected profile/store and authorization",
    "v10; AES-128-CBC; OS-authorized Keychain key"
#else
    "v11", "saltysalt", 1,
    "v11 requires an authorized unlocked OS key store; no basic/empty-key fallback is used.",
    "Selected Cookie cipher is not v11; no v10/basic/v12/v20 or empty-key fallback is attempted",
    "Chrome v11 ciphertext framing is invalid",
    "OS key was readable but v11 decryption failed; check selected profile/store and authorization",
    "v11; AES-128-CBC; OS-authorized key"
#endif
};

static bool identity_equal(const struct stat *a, const struct stat *b)
{
    return bs_stat_identity_equal(a, b);
}

/* 1 = safe in-memory image, 0 = defer this metadata-only WAL/journal probe,
 * -1 = error. SQLite never opens the original profile, even read-only. */
static int schema_snapshot(const char *path, sqlite3 **db, unsigned char **image, bs_error *e)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        bs_fail(e, BS_SOURCE, "Cannot read Chrome database header");
        return -1;
    }
    struct stat before, after, current;
    unsigned char header[20];
    int result = -1;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 20 ||
        before.st_size > BS_LIMIT) {
        bs_fail(e, BS_SOURCE,
                "Chrome metadata image exceeds limits or is not a regular SQLite file");
        goto done;
    }
    if (pread(fd, header, sizeof header, 0) != (ssize_t)sizeof header ||
        memcmp(header, "SQLite format 3\0", 16)) {
        bs_fail(e, BS_SOURCE, "Invalid Chrome SQLite header");
        goto done;
    }
    if (header[18] == 2 || header[19] == 2) {
        result = 0;
        goto done;
    }
    const char *suffixes[] = {"-wal", "-journal"};
    for (size_t i = 0; i < 2; i++) {
        char *sidecar = NULL;
        if (asprintf(&sidecar, "%s%s", path, suffixes[i]) < 0) {
            bs_fail(e, BS_IO, "Out of memory");
            goto done;
        }
        struct stat st;
        bool active = !lstat(sidecar, &st) && (!S_ISREG(st.st_mode) || st.st_size > 0);
        free(sidecar);
        if (active) {
            result = 0;
            goto done;
        }
    }
    *image = sqlite3_malloc64((sqlite3_uint64)before.st_size);
    if (!*image) {
        bs_fail(e, BS_IO, "Cannot allocate bounded metadata snapshot");
        goto done;
    }
    size_t used = 0;
    while (used < (size_t)before.st_size) {
        ssize_t n = read(fd, *image + used, (size_t)before.st_size - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            bs_fail(e, BS_BUSY, "Chrome metadata changed while reading");
            goto done;
        }
        used += (size_t)n;
    }
    if (fstat(fd, &after) || lstat(path, &current) || !identity_equal(&before, &after) ||
        !identity_equal(&before, &current)) {
        bs_fail(e, BS_BUSY, "Chrome metadata changed while reading");
        goto done;
    }
    for (size_t i = 0; i < 2; i++) {
        char *sidecar = NULL;
        if (asprintf(&sidecar, "%s%s", path, suffixes[i]) < 0) {
            bs_fail(e, BS_IO, "Out of memory");
            goto done;
        }
        struct stat st;
        bool active = !lstat(sidecar, &st) && (!S_ISREG(st.st_mode) || st.st_size > 0);
        free(sidecar);
        if (active) {
            result = 0;
            goto done;
        }
    }
    if ((*image)[18] == 2 || (*image)[19] == 2) {
        result = 0;
        goto done;
    }
    if (sqlite3_open(":memory:", db) != SQLITE_OK ||
        sqlite3_deserialize(*db, "main", *image, before.st_size, before.st_size,
                            SQLITE_DESERIALIZE_READONLY) != SQLITE_OK) {
        bs_fail(e, BS_SOURCE, "Cannot open Chrome metadata snapshot");
        goto done;
    }
    result = 1;
done:
    close(fd);
    if (result != 1) {
        sqlite3_close(*db);
        *db = NULL;
        sqlite3_free(*image);
        *image = NULL;
    }
    return result;
}

/* This capability probe reads schema/counts and key-store metadata only;
 * unlike extraction it never retrieves a secret or decrypts a Cookie. */
json_t *bs_chrome_offline_doctor(const bs_options *o, bs_error *e)
{
    const char *profile = o->profile;
    json_t *report = json_pack(
        "{s:s,s:s,s:b,s:s,s:s,s:s}", "browser", "chrome", "backend", "offline", "cookie_extraction",
        0, "status", "conditional", "key_storage_provider", "normal-user-session-api", "reason",
        chrome_format.key_reason);
    bs_error probe_error = {0};
    json_t *provider = bs_key_store_probe(o, &probe_error);
    if (provider) {
        bool available = !strcmp(bs_str(provider, "status"), "available");
        json_object_set_new(report, "cookie_extraction", available ? json_null() : json_false());
        json_object_set_new(report, "status",
                            json_string(available ? "key-store-available" : "key-store-blocked"));
        json_object_set_new(report, "key_store", provider);
        json_object_set_new(report, "key_store_error_code", json_integer(probe_error.code));
        json_object_set_new(report, "key_read",
                            json_string("not-requested; diagnostics do not retrieve secrets"));
    } else {
        json_object_set_new(report, "key_store",
                            json_pack("{s:s,s:i,s:s}", "status", "probe-failed", "error_code",
                                      probe_error.code, "reason", probe_error.message));
    }
    if (!profile) {
        json_object_set_new(report, "schema_probe",
                            json_string("not-requested; supply --profile to inspect metadata"));
        return report;
    }
    const char *suffixes[] = {"/Network/Cookies", "/Cookies", "/Default/Network/Cookies",
                              "/Default/Cookies"};
    char *path = NULL;
    for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
        char *candidate = NULL;
        if (asprintf(&candidate, "%s%s", profile, suffixes[i]) < 0) {
            json_decref(report);
            bs_fail(e, BS_IO, "Out of memory");
            return NULL;
        }
        struct stat st;
        if (!lstat(candidate, &st) && S_ISREG(st.st_mode)) {
            path = candidate;
            break;
        }
        free(candidate);
    }
    if (!path) {
        json_decref(report);
        bs_fail(e, BS_SOURCE, "No Chrome Cookie DB in the selected profile");
        return NULL;
    }
    sqlite3 *db = NULL;
    unsigned char *image = NULL;
    int snapshot = schema_snapshot(path, &db, &image, e);
    free(path);
    if (snapshot == 0) {
        json_object_set_new(report, "schema_probe",
                            json_string("deferred: WAL/rollback state requires a consistent "
                                        "snapshot; original SQLite is never opened"));
        json_object_set_new(report, "encrypted_value_column", json_null());
        json_object_set_new(report, "records", json_null());
        return report;
    }
    if (snapshot < 0) {
        json_decref(report);
        return NULL;
    }
    sqlite3_busy_timeout(db, 100);
    sqlite3_exec(db, "PRAGMA query_only=ON; BEGIN", NULL, NULL, NULL);
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(db, "PRAGMA table_info(cookies)", -1, &s, NULL);
    bool encrypted = false, value = false, host = false;
    int fields = 0;
    if (rc == SQLITE_OK)
        while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
            const char *name = (const char *)sqlite3_column_text(s, 1);
            if (!name)
                continue;
            encrypted |= !strcmp(name, "encrypted_value");
            value |= !strcmp(name, "value");
            host |= !strcmp(name, "host_key");
            fields++;
        }
    sqlite3_finalize(s);
    s = NULL;
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
        sqlite3_close(db);
        sqlite3_free(image);
        json_decref(report);
        bs_fail(e, BS_BUSY,
                "Chrome schema is locked; close that profile normally or use managed live");
        return NULL;
    }
    if (rc != SQLITE_DONE || !fields || !host) {
        sqlite3_close(db);
        sqlite3_free(image);
        json_decref(report);
        bs_fail(e, BS_SOURCE, "Unrecognized Chrome Cookie schema");
        return NULL;
    }
    json_object_set_new(report, "schema_fields", json_integer(fields));
    json_object_set_new(report, "encrypted_value_column", json_boolean(encrypted));
    json_object_set_new(report, "plaintext_value_column", json_boolean(value));
    if (encrypted) {
        rc = sqlite3_prepare_v2(
            db, "SELECT count(*),coalesce(sum(length(encrypted_value)>0),0) FROM cookies", -1, &s,
            NULL);
        if (rc == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
            json_object_set_new(report, "records", json_integer(sqlite3_column_int64(s, 0)));
            json_object_set_new(report, "encrypted_records",
                                json_integer(sqlite3_column_int64(s, 1)));
        }
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    sqlite3_free(image);
    json_object_set_new(report, "schema_probe",
                        json_string("read-only in-memory metadata; no keys or values selected; "
                                    "stable metadata is not atomic snapshot proof"));
    return report;
}

typedef struct {
    const bs_options *options;
    const char *url;
    int schema_version;
} chrome_query;

static char *cookie_path(const char *profile, bs_error *e)
{
    if (!profile) {
        bs_fail(e, BS_USAGE, "Chrome offline requires an explicit profile directory");
        return NULL;
    }
    const char *suffixes[] = {"/Network/Cookies", "/Cookies", "/Default/Network/Cookies",
                              "/Default/Cookies"};
    for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
        char *path = NULL;
        if (asprintf(&path, "%s%s", profile, suffixes[i]) < 0) {
            bs_fail(e, BS_IO, "Out of memory");
            return NULL;
        }
        struct stat st;
        if (!lstat(path, &st) && S_ISREG(st.st_mode))
            return path;
        free(path);
    }
    bs_fail(e, BS_SOURCE, "No Chrome Cookie DB in selected profile");
    return NULL;
}

static json_t *sql_text(sqlite3_stmt *s, int i, bs_error *e)
{
    if (sqlite3_column_type(s, i) == SQLITE_NULL)
        return json_null();
    if (sqlite3_column_type(s, i) != SQLITE_TEXT) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie text field has an invalid SQLite type");
        return NULL;
    }
    int size = sqlite3_column_bytes(s, i);
    const char *text = (const char *)sqlite3_column_text(s, i);
    if (!text || size > 65536 || memchr(text, 0, (size_t)size)) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie contains oversized or invalid text");
        return NULL;
    }
    json_t *value = json_stringn(text, (size_t)size);
    if (!value)
        bs_fail(e, BS_SOURCE, "Chrome Cookie text is not UTF-8");
    return value;
}

static json_t *sql_bool(sqlite3_stmt *s, int i)
{
    if (sqlite3_column_type(s, i) != SQLITE_INTEGER)
        return json_null();
    sqlite3_int64 v = sqlite3_column_int64(s, i);
    return v == 0 ? json_false() : v == 1 ? json_true() : json_null();
}

static json_t *read_scoped(sqlite3 *db, void *opaque, bs_error *e)
{
    chrome_query *q = opaque;
    bs_url url;
    if (!bs_url_parse(q->url, &url, e))
        return NULL;
    sqlite3_stmt *s = NULL;
    json_t *rows = NULL;
    if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key='version'", -1, &s, NULL) !=
            SQLITE_OK ||
        sqlite3_step(s) != SQLITE_ROW) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie meta.version is missing");
        goto done;
    }
    int version_type = sqlite3_column_type(s, 0);
    const char *version = (const char *)sqlite3_column_text(s, 0);
    if ((version_type != SQLITE_TEXT && version_type != SQLITE_INTEGER) || !version || !*version ||
        strlen(version) != (size_t)sqlite3_column_bytes(s, 0) ||
        strspn(version, "0123456789") != strlen(version)) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie meta.version is not a canonical integer");
        goto done;
    }
    errno = 0;
    char *version_end;
    long parsed_version = strtol(version, &version_end, 10);
    if (errno || *version_end || parsed_version < chrome_format.min_schema ||
        parsed_version > chrome_format.max_schema) {
        bs_fail(e, BS_UNSUPPORTED,
                "Chrome Cookie schema version is outside supported range 10..24");
        goto done;
    }
    q->schema_version = (int)parsed_version;
    if (sqlite3_step(s) != SQLITE_DONE) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie meta.version is ambiguous");
        goto done;
    }
    sqlite3_finalize(s);
    s = NULL;
    const char *columns[] = {
        "name",           "value",     "host_key",           "path",
        "expires_utc",    "is_secure", "is_httponly",        "has_expires",
        "is_persistent",  "samesite",  "top_frame_site_key", "has_cross_site_ancestor",
        "encrypted_value"};
    enum { N = 13, BLOB = 12 };
    bool found[N] = {0};
    if (sqlite3_prepare_v2(db, "PRAGMA table_info(cookies)", -1, &s, NULL) != SQLITE_OK)
        goto sql_error;
    int rc;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(s, 1);
        if (name)
            for (int i = 0; i < N; i++)
                if (!strcmp(name, columns[i]))
                    found[i] = true;
    }
    sqlite3_finalize(s);
    s = NULL;
    if (rc != SQLITE_DONE)
        goto sql_error;
    if (!found[0] || !found[1] || !found[2] || !found[3] || !found[BLOB]) {
        bs_fail(e, BS_SOURCE, "Chrome Cookie schema lacks required columns");
        goto done;
    }
    char sql[4096] = "SELECT ";
    size_t length = strlen(sql);
    for (int i = 0; i < N; i++)
        length += (size_t)snprintf(sql + length, sizeof sql - length, "%s%s", i ? "," : "",
                                   found[i] ? columns[i] : "NULL");
    size_t hosts = 1;
    for (const char *p = url.host; *p; p++)
        if (*p == '.')
            hosts++;
    if (hosts > 128) {
        bs_fail(e, BS_USAGE, "Too many URL host labels");
        goto done;
    }
    length +=
        (size_t)snprintf(sql + length, sizeof sql - length, " FROM cookies WHERE host_key IN (");
    for (size_t i = 0; i < hosts * 2; i++)
        length += (size_t)snprintf(sql + length, sizeof sql - length, "%s?", i ? "," : "");
    snprintf(sql + length, sizeof sql - length,
             ") AND substr(?,1,length(path))=path ORDER BY host_key,path,name");
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK)
        goto sql_error;
    const char *part = url.host;
    int parameter = 1;
    while (part && *part) {
        sqlite3_bind_text(s, parameter++, part, -1, SQLITE_TRANSIENT);
        char *dot = NULL;
        if (asprintf(&dot, ".%s", part) < 0) {
            bs_fail(e, BS_IO, "Out of memory");
            goto done;
        }
        sqlite3_bind_text(s, parameter++, dot, -1, SQLITE_TRANSIENT);
        free(dot);
        const char *next = strchr(part, '.');
        part = next ? next + 1 : NULL;
    }
    sqlite3_bind_text(s, parameter, url.path, -1, SQLITE_TRANSIENT);
    rows = json_array();
    if (!rows) {
        bs_fail(e, BS_IO, "Cannot allocate scoped Chrome result");
        goto done;
    }
    size_t result_bytes = 0;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        json_t *c = json_object();
        if (!c) {
            bs_fail(e, BS_IO, "Cannot allocate Chrome Cookie record");
            goto done_error;
        }
        const char *keys[] = {"name", "value", "domain", "path"};
        for (int i = 0; i < 4; i++) {
            json_t *v = sql_text(s, i, e);
            if (!v || !json_is_string(v)) {
                if (!e->code)
                    bs_fail(e, BS_SOURCE, "Required Chrome Cookie text field is null");
                json_decref(v);
                json_decref(c);
                goto done_error;
            }
            if (json_object_set_new(c, keys[i], v)) {
                json_decref(c);
                bs_fail(e, BS_IO, "Cannot allocate Chrome Cookie field");
                goto done_error;
            }
        }
        const char *domain = bs_str(c, "domain");
        json_object_set_new(c, "host_only", json_boolean(domain[0] != '.'));
        json_object_set_new(c, "host_only_basis",
                            json_string("Chrome host_key leading-dot convention"));
        json_object_set_new(c, "secure", sql_bool(s, 5));
        json_object_set_new(c, "http_only", sql_bool(s, 6));
        json_t *persistent = sql_bool(s, 8), *has_expires = sql_bool(s, 7);
        json_object_set_new(c, "session_only",
                            json_is_boolean(persistent) ? json_boolean(json_is_false(persistent))
                                                        : json_null());
        json_object_set_new(c, "has_expires", has_expires);
        json_object_set_new(c, "is_persistent", persistent);
        if (sqlite3_column_type(s, 4) == SQLITE_INTEGER &&
            (json_is_true(has_expires) || json_is_true(persistent)) &&
            !json_is_true(json_object_get(c, "session_only"))) {
            /* Chromium base::Time microseconds since 1601-01-01 UTC. */
            double seconds = (double)sqlite3_column_int64(s, 4) / 1000000.0 - 11644473600.0;
            json_object_set_new(c, "expires", json_real(seconds));
        } else
            json_object_set_new(c, "expires", json_null());
        const char *same = NULL;
        if (sqlite3_column_type(s, 9) == SQLITE_INTEGER)
            switch (sqlite3_column_int(s, 9)) {
            case -1:
                same = "unspecified";
                break;
            case 0:
                same = "none";
                break;
            case 1:
                same = "lax";
                break;
            case 2:
                same = "strict";
                break;
            }
        json_object_set_new(c, "same_site", same ? json_string(same) : json_null());
        json_t *site = sql_text(s, 10, e);
        if (!site) {
            json_decref(c);
            goto done_error;
        }
        json_t *partition = json_is_null(site)
                                ? json_null()
                                : json_pack("{s:O,s:O}", "top_frame_site_key", site,
                                            "has_cross_site_ancestor", sql_bool(s, 11));
        json_decref(site);
        json_object_set_new(c, "partition", partition);
        json_object_set_new(c, "context", json_string("default"));
        json_object_set_new(c, "origin_attributes", json_null());
        json_object_set_new(c, "applicability", json_string("unknown"));
        bs_cookie_metadata view = bs_cookie_decode(c);
        bs_cookie_query query = {&url, q->options->context, NULL};
        if (!bs_cookie_applies(&view, &query, (double)time(NULL))) {
            json_decref(c);
            continue;
        }
        int cipher_type = sqlite3_column_type(s, BLOB);
        int bytes = sqlite3_column_bytes(s, BLOB);
        const unsigned char *blob = sqlite3_column_blob(s, BLOB);
        if (cipher_type != SQLITE_BLOB && !(cipher_type == SQLITE_TEXT && bytes == 0)) {
            json_decref(c);
            bs_fail(e, BS_SOURCE, "Chrome encrypted_value has an invalid SQLite type");
            goto done_error;
        }
        /* Allow worst-case JSON escaping of text and decrypted payload. */
        size_t row_bytes = 1024;
        for (int field = 0; field < 4; field++)
            row_bytes += json_string_length(json_object_get(c, keys[field])) * 6;
        if (!json_is_null(json_object_get(c, "partition")))
            row_bytes += json_string_length(json_object_get(json_object_get(c, "partition"),
                                                            "top_frame_site_key")) *
                         6;
        if (bytes < 0 || bytes > 65536 || (bytes && !blob) || json_array_size(rows) >= 65536 ||
            row_bytes > BS_LIMIT - result_bytes ||
            (size_t)bytes * 6 > BS_LIMIT - result_bytes - row_bytes) {
            json_decref(c);
            bs_fail(e, BS_SOURCE, "Scoped Chrome Cookie result exceeds limits");
            goto done_error;
        }
        result_bytes += row_bytes + (size_t)bytes * 6;
        if (bytes) {
            if (*bs_str(c, "value")) {
                json_decref(c);
                bs_fail(e, BS_SOURCE, "Chrome Cookie has both plaintext and encrypted values");
                goto done_error;
            }
            if (bytes < 3 || memcmp(blob, chrome_format.tag, 3)) {
                json_decref(c);
                bs_fail(e, BS_UNSUPPORTED, "%s", chrome_format.cipher_error);
                goto done_error;
            }
            if (bytes < 19 || (bytes - 3) % 16) {
                json_decref(c);
                bs_fail(e, BS_SOURCE, "%s", chrome_format.framing_error);
                goto done_error;
            }
            char *hex = malloc((size_t)bytes * 2 + 1);
            if (!hex) {
                json_decref(c);
                bs_fail(e, BS_IO, "Out of memory");
                goto done_error;
            }
            static const char digits[] = "0123456789abcdef";
            for (int i = 0; i < bytes; i++) {
                hex[(size_t)i * 2] = digits[blob[i] >> 4];
                hex[(size_t)i * 2 + 1] = digits[blob[i] & 15];
            }
            hex[(size_t)bytes * 2] = 0;
            int stored = json_object_set_new(c, "_encrypted", json_string(hex));
            free(hex);
            if (stored) {
                json_decref(c);
                bs_fail(e, BS_IO, "Cannot retain encrypted Cookie for authorized decryption");
                goto done_error;
            }
        }
        if (json_array_append_new(rows, c)) {
            bs_fail(e, BS_IO, "Cannot append Chrome Cookie record");
            goto done_error;
        }
    }
    if (rc != SQLITE_DONE)
        goto sql_error;
    goto done;
sql_error:
    bs_fail(e, BS_SOURCE, "Chrome Cookie SQL/schema operation failed (content omitted)");
done_error:
    json_decref(rows);
    rows = NULL;
done:
    sqlite3_finalize(s);
    bs_url_free(&url);
    return rows;
}

static bool decrypt_row(json_t *c, const unsigned char key[16], int schema, bs_error *e)
{
    const char *hex = bs_str(c, "_encrypted");
    if (!*hex) {
        json_object_set_new(c, "encryption", json_string("plaintext database field"));
        return true;
    }
    size_t n = strlen(hex) / 2;
    unsigned char *cipher = malloc(n), *plain = malloc(n + 1);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    bool ok = false;
    int a = 0, b = 0;
    size_t plain_size = 0;
    if (!cipher || !plain || !ctx) {
        bs_fail(e, BS_IO, "Cannot allocate decrypt context");
        goto done;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char high = (unsigned char)hex[i * 2], low = (unsigned char)hex[i * 2 + 1];
        int hi = high >= '0' && high <= '9'   ? high - '0'
                 : high >= 'a' && high <= 'f' ? high - 'a' + 10
                                              : -1;
        int lo = low >= '0' && low <= '9'   ? low - '0'
                 : low >= 'a' && low <= 'f' ? low - 'a' + 10
                                            : -1;
        if (hi < 0 || lo < 0) {
            bs_fail(e, BS_SOURCE, "Invalid internal cipher representation");
            goto done;
        }
        cipher[i] = (unsigned char)((unsigned)hi * 16u + (unsigned)lo);
    }
    unsigned char iv[16];
    memset(iv, ' ', sizeof iv);
    if (n < 19 || (n - 3) % 16 || EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, plain, &a, cipher + 3, (int)n - 3) != 1 ||
        EVP_DecryptFinal_ex(ctx, plain + a, &b) != 1) {
        bs_fail(e, BS_PERMISSION, "%s", chrome_format.decryption_error);
        goto done;
    }
    plain_size = (size_t)(a + b);
    size_t offset = 0;
    if (schema >= chrome_format.host_digest_schema) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned digest_size = 0;
        const char *host = bs_str(c, "domain");
        if (EVP_Digest(host, strlen(host), digest, &digest_size, EVP_sha256(), NULL) != 1 ||
            digest_size != 32 || plain_size < 32 || CRYPTO_memcmp(plain, digest, 32)) {
            bs_fail(
                e, BS_SOURCE,
                "Decrypted Cookie host digest failed; mismatched key/profile or corrupted data");
            goto done;
        }
        offset = 32;
    }
    if (memchr(plain + offset, 0, plain_size - offset)) {
        bs_fail(e, BS_SOURCE, "Decrypted Cookie value contains unsupported NUL bytes");
        goto done;
    }
    json_t *value = json_stringn((char *)plain + offset, plain_size - offset);
    if (!value) {
        bs_fail(e, BS_SOURCE, "Decrypted Cookie value is not UTF-8");
        goto done;
    }
    if (json_object_set_new(c, "value", value)) {
        bs_fail(e, BS_IO, "Cannot retain decrypted Cookie value");
        goto done;
    }
    json_object_del(c, "_encrypted");
    json_object_set_new(c, "encryption", json_string(chrome_format.encryption));
    json_object_set_new(
        c, "integrity",
        json_string(schema >= chrome_format.host_digest_schema
                        ? "host SHA-256 verified; CBC is not authenticated encryption"
                        : "legacy CBC padding only; not authenticated"));
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    if (plain) {
        OPENSSL_cleanse(plain, n + 1);
        free(plain);
    }
    if (cipher) {
        OPENSSL_cleanse(cipher, n);
        free(cipher);
    }
    return ok;
}

json_t *bs_chrome_offline_cookies(const char *profile, const bs_options *o, const char *url,
                                  json_t **source, bs_error *e)
{
    if (source)
        *source = NULL;
    char *path = cookie_path(profile, e);
    if (!path)
        return NULL;
    chrome_query q = {.options = o, .url = url};
    json_t *metadata = NULL,
           *rows = bs_private_db_read(path, read_scoped, &q, o->timeout_ms, &metadata, e);
    free(path);
    if (!rows)
        return NULL;
    bool encrypted = false;
    size_t i;
    json_t *c;
    json_array_foreach(rows, i, c) if (json_object_get(c, "_encrypted")) encrypted = true;
    unsigned char key[16] = {0};
    bs_secret secret = {0};
    json_t *provider = NULL;
    if (encrypted) {
        if (!bs_key_store_read(o, &secret, &provider, e))
            goto fail;
        if (secret.size == 0 || secret.size > INT_MAX ||
            PKCS5_PBKDF2_HMAC((const char *)secret.data, (int)secret.size,
                              (const unsigned char *)chrome_format.salt,
                              (int)strlen(chrome_format.salt), chrome_format.pbkdf2_iterations,
                              EVP_sha1(), 16, key) != 1) {
            bs_fail(e, BS_PROTOCOL, "OS key derivation failed");
            goto fail;
        }
        bs_secret_clear(&secret);
    } else
        provider = json_pack("{s:s,s:s}", "status", "not-needed", "reason",
                             "No scoped encrypted Cookie requires an OS key");
    json_array_foreach(rows, i, c) if (!decrypt_row(c, key, q.schema_version, e)) goto fail;
    OPENSSL_cleanse(key, sizeof key);
    json_object_set_new(metadata, "browser", json_string("chrome"));
    json_object_set_new(metadata, "backend", json_string("offline"));
    json_object_set_new(metadata, "source", json_string("cookies; private SQLite snapshot"));
    json_object_set_new(metadata, "schema_version", json_integer(q.schema_version));
    json_object_set_new(metadata, "persisted_only", json_true());
    json_object_set_new(metadata, "stale", json_true());
    json_object_set_new(metadata, "key_store", provider);
    provider = NULL;
    json_object_set_new(metadata, "crypto_source_revision", json_string(chrome_format.revision));
    if (source)
        *source = metadata;
    else
        json_decref(metadata);
    return rows;
fail:
    bs_secret_clear(&secret);
    OPENSSL_cleanse(key, sizeof key);
    json_decref(provider);
    json_decref(metadata);
    json_decref(rows);
    return NULL;
}
