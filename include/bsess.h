#ifndef BSESS_H
#define BSESS_H

#include "bsess_brand.h"
#include "bsess_cookie.h"
#include "bsess_tab.h"

#include <jansson.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#define BS_LIMIT (64u * 1024u * 1024u)
enum {
    BS_USAGE = 2,
    BS_SOURCE = 3,
    BS_UNSUPPORTED = 4,
    BS_PERMISSION = 5,
    BS_BUSY = 6,
    BS_IO = 7,
    BS_PROTOCOL = 8
};

typedef struct {
    int code;
    char message[512];
} bs_error;
typedef struct {
    const char *browser, *profile, *tab, *url, *context, *top_level_site;
    const char *instance, *backend, *format, *output, *binary, *patterns, *key_store;
    const char *command, *color, *name;
    /* Optional in-process metadata binding, not a CLI filter. Borrowed from
     * the caller's retained tab snapshot through live acquisition. */
    const bs_tab_metadata *tab_binding;
    bool pick, help;
    bool fetch, all, cookies, session, redact, headless, temporary;
    long timeout_ms;
} bs_options;
typedef struct {
    const char *name;
    int short_name;
    bool argument;
    const char *choices;
    const char *help;
} bs_optdef;

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 3, 4)))
#endif
void bs_fail(bs_error *e, int code, const char *fmt, ...);
double bs_now(void);
bool bs_url_parse(const char *url, bs_url *parts, bs_error *e);
void bs_url_free(bs_url *parts);
/* Borrowed decode; stable selection returns an owned array sharing unmodified
 * records. Failure leaves the input unchanged. */
bs_cookie_metadata bs_cookie_decode(const json_t *record);
json_t *bs_cookie_select(const json_t *records, const bs_cookie_query *query, double now, bs_error *e);
json_t *bs_read_json(const char *path, bs_error *e);
bool bs_write_new(const char *path, const char *data, size_t size, bs_error *e);
char *bs_runtime_root(bs_error *e);
const char *bs_str(const json_t *o, const char *key);
/* Transactional borrowed decoders: failure never publishes a partial view.
 * Caller starts batches empty and frees their arrays before replacing JSON. */
bool bs_tab_decode(const json_t *record, bs_tab_metadata *out, bs_error *e);
bool bs_tab_batch_decode(const json_t *records, bs_tab_batch *out, bs_error *e);
bool bs_tab_cache_decode(const json_t *record, bs_tab_cache *out, bs_error *e);
/* New environment names take precedence; BSESS_* remains a compatibility alias. */
const char *bs_env(const char *suffix);

/* All returned JSON and strings belong to the caller. Error returns are NULL.
 * Cookie keys: name,value,domain,host_only,path,expires,secure,http_only,
 * same_site,session_only,context,origin_attributes,partition,applicability.
 * Unavailable fields must be JSON null, not guessed false/empty values.
 * Tabs: id,url,title,context,generation; live IDs are protocol target/context IDs.
 */
json_t *bs_ff_profiles(bs_error *e);
char *bs_ff_profile(const char *selection, bs_error *e);
char *bs_ff_default_profile(bs_error *e);
json_t *bs_ff_tabs(const char *profile, bs_error *e);
json_t *bs_ff_cookies(const char *profile, const bs_options *o, const char *url, json_t **source,
                      bs_error *e);
json_t *bs_ff_doctor(const char *profile, bs_error *e);
json_t *bs_chrome_offline_doctor(const bs_options *o, bs_error *e);
/* Google Chrome metadata discovery. NULL selection requires one candidate;
 * explicit directory / discovered ID / unique name selects one owned path. */
json_t *bs_chrome_profiles(bs_error *e);
char *bs_chrome_profile(const char *selection, bs_error *e);
json_t *bs_chrome_offline_cookies(const char *profile, const bs_options *o, const char *url,
                                  json_t **source, bs_error *e);
typedef struct {
    unsigned char *data;
    size_t size;
} bs_secret;
json_t *bs_key_store_probe(const bs_options *o, bs_error *e);
bool bs_key_store_read(const bs_options *o, bs_secret *secret, json_t **diagnostic, bs_error *e);
void bs_secret_clear(bs_secret *secret);
struct sqlite3;
typedef json_t *(*bs_db_reader)(struct sqlite3 *db, void *context, bs_error *e);
json_t *bs_private_db_read(const char *path, bs_db_reader reader, void *context, long timeout_ms,
                           json_t **source, bs_error *e);

json_t *bs_live_tabs(const bs_options *o, bs_error *e);
json_t *bs_live_cookies(const bs_options *o, const char *url, json_t **source, bs_error *e);
json_t *bs_live_doctor(const bs_options *o, bs_error *e);
json_t *bs_browser_launch(const bs_options *o, bs_error *e);
json_t *bs_browser_stop(const bs_options *o, bs_error *e);
char *bs_instance_browser(const bs_options *o, bs_error *e);
void bs_ux_render(FILE *f, json_t *data, const bs_options *o);
bool bs_ux_color(const bs_options *o, int fd);
void bs_ux_escape(FILE *f, const char *s);

const bs_optdef *bs_option_registry(size_t *count);
bool bs_command_exists(const char *name);
int bs_completion(const char *shell, FILE *out, bs_error *e);
int bs_complete_words(int argc, char **argv, FILE *out, bs_error *e);
json_t *bs_session_bundles(json_t *cookies, const bs_options *o, bs_error *e);
/* CLI boundary: atomically replace the owned array, retaining only candidates
 * for fetch using the same classification that builds bundles. */
json_t *bs_session_select(json_t **cookies, const bs_options *o, bs_error *e);

/* Offline refs preserve formal IDs. Saved refs expire after 300 seconds.
 * Picker reads stdin, renders metadata on stderr, and returns an owned string:
 * a profile path for profiles, otherwise a formal tab ID. Callers must revalidate
 * the selected metadata before reading any secrets.
 * bs_ux_refs atomically replaces eligible records with shallow annotated copies
 * only after optional cache persistence succeeds; existing record aliases stay
 * unchanged. Any failure leaves the input array and its records unchanged. */
bool bs_ux_refs(json_t *tabs, const char *profile, const bs_options *o, bool save, bs_error *e);
char *bs_ux_resolve(const char *ref, json_t *tabs, const char *profile, const bs_options *o,
                    bs_error *e);
char *bs_ux_pick(json_t *records, bool profiles, bs_error *e);

#endif
