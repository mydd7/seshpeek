#include "bsess.h"
#include "bsess_platform.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PROFILE_LIMIT 4096u
/* Application safety bound, not a measured Chrome compatibility limit. */
#define METADATA_LIMIT (1024u * 1024u)

/* Discovery reads only bounded, regular metadata files, never cookie stores. */
static json_t *metadata(const char *path, bool *missing, bs_error *e)
{
    *missing = false;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            *missing = true;
            return NULL;
        }
        bs_fail(e, BS_SOURCE, "Cannot read Chrome profile metadata");
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > METADATA_LIMIT) {
        close(fd);
        bs_fail(e, BS_SOURCE, "Invalid or oversized Chrome profile metadata");
        return NULL;
    }
    size_t size = (size_t)st.st_size;
    char *data = malloc(size + 1);
    if (!data) {
        close(fd);
        bs_fail(e, BS_IO, "Out of memory");
        return NULL;
    }
    size_t used = 0;
    while (used < size) {
        ssize_t n = read(fd, data + used, size - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    char extra;
    ssize_t tail = read(fd, &extra, 1);
    struct stat after, named;
    bool stable = !fstat(fd, &after) && bs_stat_identity_equal(&st, &after) &&
                  !lstat(path, &named) && S_ISREG(named.st_mode) &&
                  bs_stat_identity_equal(&after, &named);
    close(fd);
    json_t *result = used == size && tail == 0 && stable
                         ? json_loadb(data, size, JSON_REJECT_DUPLICATES, NULL) : NULL;
    free(data);
    if (!json_is_object(result)) {
        json_decref(result);
        bs_fail(e, BS_SOURCE, "Malformed or changing Chrome profile metadata");
        return NULL;
    }
    return result;
}

static bool leaf_safe(const char *leaf)
{
    if (!*leaf || strlen(leaf) > 255 || !strcmp(leaf, ".") || !strcmp(leaf, ".."))
        return false;
    for (const unsigned char *p = (const unsigned char *)leaf; *p; ++p)
        if (*p < 32 || *p == 127 || *p == '/' || *p == '\\')
            return false;
    return true;
}

static bool add_profile(json_t *out, const char *root, const char *leaf, const char *name,
                        bs_error *e)
{
    if (!leaf_safe(leaf)) {
        bs_fail(e, BS_SOURCE, "Unsafe Chrome profile registration");
        return false;
    }
    char *candidate = NULL;
    if (asprintf(&candidate, "%s/%s", root, leaf) < 0) {
        bs_fail(e, BS_IO, "Out of memory");
        return false;
    }
    char *path = realpath(candidate, NULL);
    free(candidate);
    if (!path) {
        if (errno == ENOENT || errno == ENOTDIR)
            return true; /* Stale registrations are not candidates. */
        bs_fail(e, BS_SOURCE, "Cannot resolve Chrome profile registration");
        return false;
    }
    struct stat st;
    size_t root_len = strlen(root);
    bool inside = !strncmp(path, root, root_len) &&
                  (root_len == 1 || path[root_len] == '/');
    if (!inside || !strcmp(path, root) || stat(path, &st) || !S_ISDIR(st.st_mode)) {
        free(path);
        bs_fail(e, BS_SOURCE, "Chrome profile registration escapes its root or is not a directory");
        return false;
    }
    size_t i;
    json_t *item;
    json_array_foreach(out, i, item) if (!strcmp(bs_str(item, "path"), path)) {
        free(path);
        return true;
    }
    if (json_array_size(out) >= PROFILE_LIMIT) {
        free(path);
        bs_fail(e, BS_SOURCE, "Too many Chrome profiles");
        return false;
    }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)path, strlen(path), digest);
    char id[sizeof "chrome-" + SHA256_DIGEST_LENGTH * 2];
    memcpy(id, "chrome-", 7);
    for (size_t j = 0; j < sizeof digest; ++j)
        snprintf(id + 7 + j * 2, 3, "%02x", digest[j]);
    item = json_pack("{s:s,s:s,s:s,s:b,s:s,s:s}", "id", id, "name", *name ? name : leaf,
                     "path", path, "default", 0, "browser", "chrome", "backend", "offline");
    free(path);
    if (!item || json_array_append_new(out, item)) {
        bs_fail(e, BS_IO, "Cannot allocate Chrome profile metadata");
        return false;
    }
    return true;
}

static bool fallback_leaf(const char *leaf)
{
    if (!strcmp(leaf, "Default"))
        return true;
    if (strncmp(leaf, "Profile ", 8) || !leaf[8])
        return false;
    for (const char *p = leaf + 8; *p; ++p)
        if (*p < '0' || *p > '9')
            return false;
    return true;
}

static bool discover_root(json_t *out, const char *input, bs_error *e)
{
    char *root = realpath(input, NULL);
    if (!root) {
        if (errno == ENOENT || errno == ENOTDIR)
            return true;
        bs_fail(e, BS_SOURCE, "Cannot resolve Chrome user data root");
        return false;
    }
    char *path = NULL;
    if (asprintf(&path, "%s/Local State", root) < 0) {
        free(root);
        bs_fail(e, BS_IO, "Out of memory");
        return false;
    }
    bool missing;
    json_t *state = metadata(path, &missing, e);
    free(path);
    bool ok = false;
    if (state) {
        json_t *profile = json_object_get(state, "profile");
        json_t *cache = json_object_get(profile, "info_cache");
        if ((profile && !json_is_object(profile)) || (cache && !json_is_object(cache)) ||
            json_object_size(cache) > PROFILE_LIMIT) {
            bs_fail(e, BS_SOURCE, "Invalid Chrome profile registration metadata");
            goto done;
        }
        const char *leaf;
        json_t *info;
        json_object_foreach(cache, leaf, info) {
            json_t *name = json_object_get(info, "name");
            if (!json_is_object(info) || (name && !json_is_string(name)) ||
                (name && strlen(json_string_value(name)) != json_string_length(name))) {
                bs_fail(e, BS_SOURCE, "Invalid Chrome profile name metadata");
                goto done;
            }
            if (!add_profile(out, root, leaf, bs_str(info, "name"), e))
                goto done;
        }
        ok = true;
    } else if (missing) {
        DIR *dir = opendir(root);
        if (!dir) {
            bs_fail(e, BS_SOURCE, "Cannot enumerate Chrome user data root");
            goto done;
        }
        struct dirent *ent;
        size_t count = 0;
        ok = true;
        while ((ent = readdir(dir))) {
            if (++count > PROFILE_LIMIT) {
                bs_fail(e, BS_SOURCE, "Too many Chrome root entries");
                ok = false;
                break;
            }
            if (!fallback_leaf(ent->d_name))
                continue;
            /* Resolve and contain the directory before reading its Preferences. */
            json_t *one = json_array();
            if (!one) {
                bs_fail(e, BS_IO, "Out of memory");
                ok = false;
                break;
            }
            ok = add_profile(one, root, ent->d_name, "", e);
            if (ok && json_array_size(one)) {
                if (asprintf(&path, "%s/Preferences", bs_str(json_array_get(one, 0), "path")) < 0) {
                    bs_fail(e, BS_IO, "Out of memory");
                    ok = false;
                } else {
                    json_t *prefs = metadata(path, &missing, e);
                    free(path);
                    if (prefs) {
                        json_t *p = json_object_get(prefs, "profile");
                        json_t *name = json_object_get(p, "name");
                        if ((p && !json_is_object(p)) || (name && !json_is_string(name)) ||
                            (name && strlen(json_string_value(name)) != json_string_length(name))) {
                            bs_fail(e, BS_SOURCE, "Invalid Chrome profile name metadata");
                            ok = false;
                        } else
                            ok = add_profile(out, root, ent->d_name, bs_str(p, "name"), e);
                        json_decref(prefs);
                    } else if (!missing)
                        ok = false;
                }
            }
            json_decref(one);
            if (!ok)
                break;
        }
        closedir(dir);
    }
done:
    json_decref(state);
    free(root);
    return ok;
}

static int profile_compare(const void *a, const void *b)
{
    return strcmp(bs_str(*(json_t *const *)a, "id"), bs_str(*(json_t *const *)b, "id"));
}

json_t *bs_chrome_profiles(bs_error *e)
{
    json_t *out = json_array();
    if (!out) {
        bs_fail(e, BS_IO, "Out of memory");
        return NULL;
    }
    const char *explicit_root = getenv("CHROME_USER_DATA_DIR");
    if (explicit_root && *explicit_root) {
        if (!discover_root(out, explicit_root, e))
            goto fail;
    } else {
        const char *base = getenv("CHROME_CONFIG_HOME");
#ifndef __APPLE__
        bool flatpak = !base || !*base;
        if (!base || !*base)
            base = getenv("XDG_CONFIG_HOME");
#endif
        char *owned = NULL;
        if (!base || !*base) {
            const char *home = getenv("HOME");
            if (!home || !*home)
                return out;
#ifdef __APPLE__
            if (asprintf(&owned, "%s/Library/Application Support/Google", home) < 0) {
#else
            if (asprintf(&owned, "%s/.config", home) < 0) {
#endif
                bs_fail(e, BS_IO, "Out of memory");
                goto fail;
            }
            base = owned;
        }
#ifdef __APPLE__
        const char *channels[] = {"Chrome", "Chrome Beta", "Chrome Dev", "Chrome Canary",
                                  "Chrome for Testing"};
#else
        const char *channels[] = {"google-chrome", "google-chrome-beta", "google-chrome-unstable",
                                  "google-chrome-canary", "google-chrome-for-testing"};
#endif
        bool ok = true;
        for (size_t i = 0; i < sizeof channels / sizeof *channels && ok; ++i) {
            char *root = NULL;
            if (asprintf(&root, "%s/%s", base, channels[i]) < 0) {
                bs_fail(e, BS_IO, "Out of memory");
                ok = false;
            } else
                ok = discover_root(out, root, e);
            free(root);
        }
        free(owned);
        if (!ok)
            goto fail;
#ifndef __APPLE__
        /* Flathub com.google.Chrome uses Google's stable Chrome package:
         * https://github.com/flathub/com.google.Chrome/blob/master/com.google.Chrome.yaml
         * Flatpak's default XDG_CONFIG_HOME is ~/.var/app/<app-id>/config:
         * https://docs.flatpak.org/en/latest/conventions.html#xdg-base-directories
         * Explicit Chrome environment overrides suppress this additional root. */
        const char *home = getenv("HOME");
        if (flatpak && home && *home) {
            char *root = NULL;
            if (asprintf(&root, "%s/.var/app/com.google.Chrome/config/google-chrome", home) < 0) {
                bs_fail(e, BS_IO, "Out of memory");
                goto fail;
            }
            ok = discover_root(out, root, e);
            free(root);
            if (!ok)
                goto fail;
        }
#endif
    }
    /* Stable output independent of directory enumeration and JSON key order. */
    size_t n = json_array_size(out);
    json_t **items = calloc(n ? n : 1, sizeof *items);
    if (!items) {
        bs_fail(e, BS_IO, "Out of memory");
        goto fail;
    }
    for (size_t i = 0; i < n; ++i)
        items[i] = json_incref(json_array_get(out, i));
    qsort(items, n, sizeof *items, profile_compare);
    json_array_clear(out);
    for (size_t i = 0; i < n; ++i) {
        if (json_array_append_new(out, items[i])) {
            for (size_t j = i + 1; j < n; ++j)
                json_decref(items[j]);
            free(items);
            bs_fail(e, BS_IO, "Cannot allocate Chrome profile metadata");
            goto fail;
        }
    }
    free(items);
    return out;
fail:
    json_decref(out);
    return NULL;
}

char *bs_chrome_profile(const char *selection, bs_error *e)
{
    /* Explicit existing directories bypass unrelated discovery metadata. Preserve
     * user-data-root selection: the cookie reader still checks Default suffixes. */
    if (selection && *selection) {
        struct stat st;
        if (!stat(selection, &st) && S_ISDIR(st.st_mode)) {
            char *path = realpath(selection, NULL);
            if (!path)
                bs_fail(e, BS_SOURCE, "Cannot resolve selected Chrome profile directory");
            return path;
        }
    }
    json_t *profiles = bs_chrome_profiles(e);
    if (!profiles)
        return NULL;
    json_t *found = NULL, *item;
    size_t i;
    json_array_foreach(profiles, i, item) {
        if (!selection || !strcmp(selection, bs_str(item, "id")) ||
            !strcmp(selection, bs_str(item, "name"))) {
            if (found) {
                bs_fail(e, BS_USAGE, "Multiple Chrome profiles; use profiles --browser chrome "
                        "--backend offline and select --profile ID or directory");
                json_decref(profiles);
                return NULL;
            }
            found = item;
        }
    }
    char *path = found ? strdup(bs_str(found, "path")) : NULL;
    if (!found)
        bs_fail(e, BS_SOURCE, "No matching Chrome profile; use profiles --browser chrome "
                "--backend offline or --profile directory");
    else if (!path)
        bs_fail(e, BS_IO, "Out of memory");
    json_decref(profiles);
    return path;
}
