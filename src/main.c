#include "bsess.h"
#include "bsess_platform.h"
#include "bsess_tui.h"
#include <ctype.h>
#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Match the installed firefox-local / Python argparse palette. Only syntax,
 * not user data, is passed here. Widths are applied before adding ANSI spans. */
static void help_syntax(FILE *f, const char *text, bool color)
{
    while (*text) {
        if (!isalnum((unsigned char)*text) && *text != '-' && *text != '_') {
            fputc(*text++, f);
            continue;
        }
        const char *start = text;
        while (isalnum((unsigned char)*text) || *text == '-' || *text == '_')
            ++text;
        size_t length = (size_t)(text - start);
        char word[64];
        const char *style = NULL;
        if (length < sizeof word) {
            memcpy(word, start, length);
            word[length] = '\0';
            bool metavar = isupper((unsigned char)*word) != 0;
            for (size_t i = 1; i < length; ++i)
                if (islower((unsigned char)word[i]))
                    metavar = false;
            if (!strcmp(word, BS_APP_NAME) || !strcmp(word, BS_TUI_NAME))
                style = "\033[1;35m";
            else if (*word == '-')
                style = "\033[1;36m";
            else if (!strcmp(word, "Usage") || !strcmp(word, "Commands") ||
                     !strcmp(word, "Options") || !strcmp(word, "Browser"))
                style = "\033[1;34m";
            else if (bs_command_exists(word) || !strcmp(word, "launch") || !strcmp(word, "stop"))
                style = "\033[1;32m";
            else if (metavar || !strcmp(word, "options"))
                style = "\033[1;33m";
        }
        if (color && style)
            fputs(style, f);
        fwrite(start, 1, length, f);
        if (color && style)
            fputs("\033[0m", f);
    }
}

static void help_row(FILE *f, const char *syntax, int width, const char *description, bool color)
{
    fputs("  ", f);
    help_syntax(f, syntax, color);
    int padding = width - (int)strlen(syntax);
    fprintf(f, "%*s%s\n", padding > 1 ? padding : 1, "", description);
}

static void help_usage(FILE *f, const char *cmd, bool color)
{
    help_syntax(f, "Usage: " BS_APP_NAME " ", color);
    if (cmd) {
        help_syntax(f, cmd, color);
        help_syntax(f,
                    !strcmp(cmd, "session") || !strcmp(cmd, "cookies") ? " URL [options]\n"
                    : !strcmp(cmd, "browser")                          ? " COMMAND [options]\n"
                    : !strcmp(cmd, "completion")                       ? " SHELL\n"
                                                                       : " [options]\n",
                    color);
        return;
    }
    help_syntax(f, "COMMAND [options]\n       " BS_TUI_NAME " [options]\n\n", color);
    help_row(f, "tabs", 20, "List tabs", color);
    help_row(f, "urls", 20, "List URLs", color);
    help_row(f, "session URL", 20, "Inspect auth/CSRF candidates", color);
    help_row(f, "cookies URL", 20, "List cookies", color);
    help_row(f, "browser COMMAND", 20, "Manage a browser", color);
    fputc('\n', f);
    help_row(f, "--help", 20, "All commands and options", color);
    help_row(f, "help COMMAND", 20, "Command help", color);
}

static void help(FILE *f, const char *cmd, const bs_options *options)
{
    bool color = bs_ux_color(options, fileno(f));
    if (cmd && !strcmp(cmd, "tui")) {
        help_syntax(
            f,
            BS_TUI_NAME
            " " BSESS_VERSION " - native terminal interface for " BS_APP_NAME "\n"
            "Usage: " BS_TUI_NAME " [--browser firefox|chrome] [scope options]\n"
            "       " BS_APP_NAME " tui [scope options] (compatibility entry)\n\n"
            "Browser -> scope -> extraction item; --profile/--instance preselects a scope.\n"
            "Requires TTY stdin/stdout and a non-dumb TERM.\n"
            "Scope: --profile, --instance, --backend, --tab or --url, --context,\n"
            "       --top-level-site, --patterns, --key-store, --timeout-ms, --color.\n"
            "h/Left back; j/Down down; k/Up up; l/Right/Enter select.\n"
            "b browser; e items; s session; c cookies; v reveal/redact; r refresh; u URL; ? help; "
            "q "
            "quit.\n"
            "Values start redacted. --redact locks redaction; v cannot override it.\n"
            "[/] scroll long result lines horizontally; 0 resets the horizontal position.\n"
            "No implicit browser launch or result saving.\n"
            "Optional Nerd Font eye: SESHPEEK_TUI_NERD_FONT=1 (ASCII by default).\n",
            color);
        return;
    }
    fprintf(f, BS_APP_NAME " " BSESS_VERSION " - scoped browser session inspection\n\n");
    help_usage(f, cmd, color);
    if (!cmd || !strcmp(cmd, "browser"))
        help_syntax(f,
                    "\nBrowser:\n"
                    "  " BS_APP_NAME " browser launch BROWSER --temporary [options]\n"
                    "  " BS_APP_NAME " browser stop --instance ID [options]\n"
                    "  BROWSER: firefox, chrome\n",
                    color);
    if (!cmd || !strcmp(cmd, "extract"))
        help_syntax(f,
                    "\nLegacy extraction:\n"
                    "  " BS_APP_NAME " extract -b BROWSER --url URL -f [-c] [-s]\n"
                    "  " BS_APP_NAME " extract -b BROWSER --tab ID -a [-c] [-s]\n",
                    color);
    fputs("\n"
          "Purpose-command default: Firefox; a unique default/profile is selected automatically.\n"
          "Explicit --instance uses its verified managed browser; never launches implicitly.\n"
          "tabs lists saved/live metadata; urls prints complete URLs, one per line.\n"
          "session extracts auth/CSRF candidates, not proof of login or a lifetime filter.\n"
          "cookies extracts all records within one URL/context; --name is exact.\n"
          "Values are secrets; use --redact to hide them. No authenticated requests.\n"
          "all is limited to the selected URL/context and supported source.\n"
          "Offline refs require tabs from the same profile/context/snapshot within 5 minutes.\n"
          "Saved state may be stale; memory-only/private data may be absent.\n\n",
          f);
    if (cmd) {
        fprintf(f, "Command: %s\n", cmd);
        if (!strcmp(cmd, "session") || !strcmp(cmd, "cookies"))
            fprintf(f,
                    "Example: " BS_APP_NAME
                    " %s https://example.test/\nTarget: URL, --url URL, --tab REF or "
                    "explicit --pick. Do not mix legacy -f/-a/-c/-s.\n\n",
                    cmd);
        else if (!strcmp(cmd, "tabs") || !strcmp(cmd, "urls"))
            fprintf(f,
                    "Example: " BS_APP_NAME
                    " %s\nMetadata only; --tab selects one tab for urls.\n\n",
                    cmd);
    } else {
        help_syntax(f, "\nCommands:\n", color);
        help_row(f, "profiles", 20, "List browser profiles", color);
        help_row(f, "doctor", 20, "Check browser support (requires -b)", color);
        help_row(f, "extract", 20, "Legacy extraction flags", color);
        help_row(f, "browser launch", 20, "Start a managed browser", color);
        help_row(f, "browser stop", 20, "Stop a managed browser", color);
        help_row(f, "completion SHELL", 20, "Generate shell completion", color);
        help_row(f, "tui", 20, "Open the TUI (or run " BS_TUI_NAME ")", color);
        fputs("Also: profiles (metadata), doctor (requires -b), extract (legacy).\n"
              "Useful options: --profile ID_OR_PATH, --json, --redact, --color auto|always|never.\n"
              "Compatibility: bsess and BSESS_* remain supported; runtime namespace is unchanged.\n"
              "Use " BS_APP_NAME " help COMMAND for options.\n",
              f);
    }
    help_syntax(f, "\nOptions:\n", color);
    size_t n;
    const bs_optdef *defs = bs_option_registry(&n);
    for (size_t i = 0; i < n; i++) {
        const char *name = defs[i].name;
        bool purpose = cmd && (!strcmp(cmd, "session") || !strcmp(cmd, "cookies"));
        bool metadata =
            cmd && (!strcmp(cmd, "tabs") || !strcmp(cmd, "urls") || !strcmp(cmd, "profiles"));
        if ((purpose || metadata) && (defs[i].short_name == 'f' || defs[i].short_name == 'a' ||
                                      defs[i].short_name == 'c' || defs[i].short_name == 's'))
            continue;
        if (cmd &&
            ((strcmp(cmd, "cookies") && !strcmp(name, "name")) ||
             (!purpose && !strcmp(name, "pick")) ||
             ((purpose || metadata) && (!strcmp(name, "headless") || !strcmp(name, "temporary") ||
                                        !strcmp(name, "binary")))))
            continue;
        char syntax[128];
        if (defs[i].short_name)
            snprintf(syntax, sizeof syntax, "-%c, --%s%s", defs[i].short_name, name,
                     defs[i].argument ? " VALUE" : "");
        else
            snprintf(syntax, sizeof syntax, "    --%s%s", name, defs[i].argument ? " VALUE" : "");
        help_row(f, syntax, 31, defs[i].help, color);
    }
    fputs("\nExit codes: 0 success (including zero matches), 2 usage, 3 source, "
          "4 unsupported, 5 permission, 6 contention, 7 IO, 8 protocol.\n",
          f);
}
static bool enum_ok(const char *s, const char *a, const char *b, const char *c)
{
    return s && (!strcmp(s, a) || (b && !strcmp(s, b)) || (c && !strcmp(s, c)));
}
static bool parse(int argc, char **argv, bs_options *o, int *pos, bs_error *e)
{
    size_t n;
    const bs_optdef *d = bs_option_registry(&n);
    struct option *opts = calloc(n + 1, sizeof *opts);
    char shorts[128] = "-";
    if (!opts) {
        bs_fail(e, BS_IO, "Out of memory");
        return false;
    }
    size_t k = 1;
    for (size_t i = 0; i < n; i++) {
        opts[i] = (struct option){d[i].name, d[i].argument ? required_argument : no_argument, NULL,
                                  d[i].short_name ? d[i].short_name : (int)(1000 + i)};
        if (d[i].short_name) {
            shorts[k++] = (char)d[i].short_name;
            if (d[i].argument)
                shorts[k++] = ':';
        }
    }
    shorts[k] = 0;
    opterr = 0;
    int c, count = 0;
    char **positionals = calloc((size_t)argc, sizeof *positionals);
    bool *seen = calloc(n, sizeof *seen);
    bool format_seen = false;
    if (!positionals || !seen) {
        free(opts);
        free(positionals);
        free(seen);
        bs_fail(e, BS_IO, "Out of memory");
        return false;
    }
    while ((c = getopt_long(argc, argv, shorts, opts, NULL)) != -1) {
        if (c == 1) {
            positionals[count++] = optarg;
            continue;
        }
        const char *name = NULL;
        for (size_t i = 0; i < n; i++)
            if (c == opts[i].val) {
                name = d[i].name;
                if (seen[i] && d[i].argument) {
                    bs_fail(e, BS_USAGE, "Repeated --%s; select it only once", name);
                    goto parse_fail;
                }
                seen[i] = true;
                break;
            }
        if (!name) {
            bs_fail(e, BS_USAGE, "Unknown option or missing option argument; use --help");
            goto parse_fail;
        }
        if (!strcmp(name, "format") || !strcmp(name, "json")) {
            const char *format = !strcmp(name, "json") ? "json" : optarg;
            if (format_seen && strcmp(o->format, format)) {
                bs_fail(e, BS_USAGE, "Conflicting formats; use --json or --format FORMAT");
                goto parse_fail;
            }
            o->format = format;
            format_seen = true;
            continue;
        }
#define VAL(N, F)                                                                                  \
    if (!strcmp(name, N))                                                                          \
    o->F = optarg
#define FLAG(N, F)                                                                                 \
    if (!strcmp(name, N))                                                                          \
    o->F = true
        VAL("browser", browser);
        else VAL("profile", profile);
        else VAL("tab", tab);
        else VAL("url", url);
        else VAL("context", context);
        else VAL("top-level-site", top_level_site);
        else VAL("instance", instance);
        else VAL("backend", backend);
        else VAL("color", color);
        else VAL("name", name);
        else VAL("output", output);
        else VAL("binary", binary);
        else VAL("patterns", patterns);
        else VAL("key-store", key_store);
        else FLAG("fetch", fetch);
        else FLAG("all", all);
        else FLAG("cookie", cookies);
        else FLAG("session", session);
        else FLAG("redact", redact);
        else FLAG("headless", headless);
        else FLAG("temporary", temporary);
        else FLAG("pick", pick);
        else FLAG("help", help);
        else if (!strcmp(name, "version"))
        {
            puts(BS_APP_NAME " " BSESS_VERSION);
            free(opts);
            free(positionals);
            free(seen);
            *pos = -1;
            return true;
        }
        else if (!strcmp(name, "timeout-ms"))
        {
            char *end;
            errno = 0;
            long x = strtol(optarg, &end, 10);
            if (errno || !*optarg || *end || x < 1 || x > 120000) {
                bs_fail(e, BS_USAGE, "timeout-ms must be between 1 and 120000");
                goto parse_fail;
            }
            o->timeout_ms = x;
        }
#undef VAL
#undef FLAG
    }
    while (optind < argc)
        positionals[count++] = argv[optind++];
    *pos = argc - count;
    for (int i = 0; i < count; i++)
        argv[*pos + i] = positionals[i];
    free(positionals);
    free(seen);
    free(opts);
    if (o->browser && !enum_ok(o->browser, "firefox", "chrome", NULL))
        bs_fail(e, BS_USAGE, "Unknown browser");
    else if (!enum_ok(o->backend, "auto", "offline", "live"))
        bs_fail(e, BS_USAGE, "Unknown backend");
    else if (!enum_ok(o->format, "text", "json", "ndjson"))
        bs_fail(e, BS_USAGE, "Unknown format");
    else if (!enum_ok(o->color, "auto", "always", "never"))
        bs_fail(e, BS_USAGE, "Unknown color mode; use auto, always or never");
#ifdef __APPLE__
    else if (o->key_store && !enum_ok(o->key_store, "auto", "keychain", NULL))
#else
    else if (o->key_store && !enum_ok(o->key_store, "auto", "secret-service", "kwallet"))
#endif
        bs_fail(e, BS_USAGE, "Unknown key store");
    else if (o->all && o->fetch)
        bs_fail(e, BS_USAGE, "--all and --fetch are mutually exclusive");
    else if (o->instance && !strcmp(o->backend, "offline"))
        bs_fail(e, BS_USAGE, "--instance conflicts with --backend offline");
    if (o->url) {
        bs_url u;
        if (!bs_url_parse(o->url, &u, e))
            return false;
        bs_url_free(&u);
    }
    if (o->top_level_site) {
        bs_url u;
        if (!bs_url_parse(o->top_level_site, &u, e))
            return false;
        bs_url_free(&u);
    }
    return !e->code;
parse_fail:
    free(positionals);
    free(seen);
    free(opts);
    return false;
}
static void redact_tree(json_t *v)
{
    if (json_is_array(v)) {
        size_t i;
        json_t *a;
        json_array_foreach(v, i, a) redact_tree(a);
        return;
    }
    if (!json_is_object(v))
        return;
    const char *key;
    json_t *a;
    json_object_foreach(v, key, a)
    {
        bool private_field =
            !strcmp(key, "value") || !strcmp(key, "url") || !strcmp(key, "title") ||
            !strcmp(key, "profile") || !strcmp(key, "profile_path") || !strcmp(key, "path") ||
            !strcmp(key, "origin_attributes") || !strcmp(key, "top_level_site") ||
            !strcmp(key, "partition") || !strcmp(key, "endpoint") || !strcmp(key, "webSocketUrl");
        const char *s = json_string_value(a);
        if ((private_field || (s && (s[0] == '/' || strstr(s, "://")))) && !json_is_null(a))
            json_object_set_new(v, key, json_string("[redacted]"));
        else
            redact_tree(a);
    }
}
static void text_render(FILE *f, json_t *v, int depth)
{
    if (depth > 24) {
        fputs("[nested data]\n", f);
        return;
    }
    if (json_is_object(v)) {
        const char *key;
        json_t *a;
        json_object_foreach(v, key, a)
        {
            json_t *key_value = json_string(key);
            char *label =
                key_value ? json_dumps(key_value, JSON_ENCODE_ANY | JSON_ENSURE_ASCII) : NULL;
            fprintf(f, "%*s%s:", depth * 2, "", label ? label : "\"?\"");
            free(label);
            json_decref(key_value);
            if (json_is_object(a) || json_is_array(a)) {
                fputc('\n', f);
                text_render(f, a, depth + 1);
            } else {
                char *s = json_dumps(a, JSON_ENCODE_ANY | JSON_ENSURE_ASCII);
                fprintf(f, " %s\n", s ? s : "null");
                free(s);
            }
        }
    } else if (json_is_array(v)) {
        size_t i;
        json_t *a;
        if (!json_array_size(v))
            fprintf(f, "%*s(none)\n", depth * 2, "");
        json_array_foreach(v, i, a)
        {
            fprintf(f, "%*s[%zu]\n", depth * 2, "", i + 1);
            text_render(f, a, depth + 1);
        }
    } else {
        char *s = json_dumps(v, JSON_ENCODE_ANY | JSON_ENSURE_ASCII);
        fprintf(f, "%*s%s\n", depth * 2, "", s ? s : "null");
        free(s);
    }
}
static bool emit(json_t *data, const bs_options *o, bs_error *e)
{
    if (o->redact)
        redact_tree(data);
    char *buffer = NULL;
    size_t size = 0;
    FILE *f = open_memstream(&buffer, &size);
    if (!f) {
        bs_fail(e, BS_IO, "Cannot allocate output buffer");
        return false;
    }
    if (!strcmp(o->format, "text")) {
        if (o->command && (!strcmp(o->command, "profiles") || !strcmp(o->command, "tabs") ||
                           !strcmp(o->command, "urls") || !strcmp(o->command, "session") ||
                           !strcmp(o->command, "cookies")))
            bs_ux_render(f, data, o);
        else
            text_render(f, data, 0);
    } else if (!strcmp(o->format, "ndjson")) {
        /* One complete, versioned result envelope per line; no partial records. */
        char *s = json_dumps(data, JSON_COMPACT | JSON_ENSURE_ASCII);
        if (s) {
            fprintf(f, "%s\n", s);
            free(s);
        } else {
            fclose(f);
            free(buffer);
            bs_fail(e, BS_IO, "JSON encoding failed");
            return false;
        }
    } else {
        char *s = json_dumps(data, JSON_INDENT(2) | JSON_ENSURE_ASCII);
        if (s) {
            fprintf(f, "%s\n", s);
            free(s);
        } else {
            fclose(f);
            free(buffer);
            bs_fail(e, BS_IO, "JSON encoding failed");
            return false;
        }
    }
    if (fclose(f)) {
        free(buffer);
        bs_fail(e, BS_IO, "Output rendering failed");
        return false;
    }
    bool ok;
    if (o->output)
        ok = bs_write_new(o->output, buffer, size, e);
    else {
        ok = fwrite(buffer, 1, size, stdout) == size && fflush(stdout) == 0;
        if (!ok)
            bs_fail(e, BS_IO, "Output stream failed");
    }
    free(buffer);
    return ok;
}
static void cache_ids(const char *kind, json_t *records)
{
    bs_error ignored = {0};
    char *root = bs_runtime_root(&ignored);
    if (!root)
        return;
    char *path = NULL, *temporary = NULL;
    if (asprintf(&path, "%s/metadata-cache.json", root) < 0)
        path = NULL;
    if (asprintf(&temporary, "%s/cache-XXXXXX", root) < 0)
        temporary = NULL;
    free(root);
    if (!path || !temporary) {
        free(path);
        free(temporary);
        return;
    }
    json_t *old = bs_read_json(path, &ignored), *cache = json_object();
    const char *kinds[] = {"profiles", "tabs", "instances"};
    for (size_t k = 0; k < 3; k++) {
        json_t *ids = json_array(), *a = json_object_get(old, kinds[k]), *value;
        size_t i;
        if (!strcmp(kind, kinds[k]))
            a = records;
        json_array_foreach(a, i, value)
        {
            const char *id = json_is_string(value) ? json_string_value(value) : bs_str(value, "id");
            if (!*id || strlen(id) > 256)
                continue;
            bool safe = true;
            for (const unsigned char *p = (const unsigned char *)id; *p; p++)
                if (!isalnum(*p) && !strchr("_.:-", *p)) {
                    safe = false;
                    break;
                }
            if (safe)
                json_array_append_new(ids, json_string(id));
            if (json_array_size(ids) >= 4096)
                break;
        }
        json_object_set_new(cache, kinds[k], ids);
    }
    json_object_set_new(cache, "schema_version", json_integer(1));
    json_object_set_new(cache, "updated_at", json_integer((json_int_t)time(NULL)));
    int fd = mkstemp(temporary);
    if (fd >= 0) {
        bool ok = !fchmod(fd, 0600) && json_dumpfd(cache, fd, JSON_COMPACT) == 0;
        if (close(fd))
            ok = false;
        if (ok && rename(temporary, path))
            ok = false;
        if (!ok)
            unlink(temporary);
    }
    json_decref(cache);
    json_decref(old);
    free(path);
    free(temporary);
}
static json_t *managed_profiles(const bs_options *o, bs_error *e)
{
    char *root = bs_runtime_root(e);
    if (!root)
        return NULL;
    DIR *d = opendir(root);
    if (!d) {
        free(root);
        bs_fail(e, BS_IO, "Cannot enumerate managed instances");
        return NULL;
    }
    json_t *a = json_array();
    struct dirent *ent;
    while ((ent = readdir(d))) {
        size_t n = strlen(ent->d_name);
        if (n < 6 || strcmp(ent->d_name + n - 5, ".json"))
            continue;
        char *p = NULL;
        if (asprintf(&p, "%s/%s", root, ent->d_name) < 0)
            continue;
        bs_error ignored = {0};
        json_t *state = bs_read_json(p, &ignored);
        free(p);
        if (!state)
            continue;
        const char *browser = bs_str(state, "browser");
        if (!strcmp(browser, o->browser)) {
            json_t *item = json_pack("{s:s,s:s,s:s}", "id", bs_str(state, "id"), "browser", browser,
                                     "source", "managed-instance");
            json_array_append_new(a, item);
        }
        json_decref(state);
    }
    closedir(d);
    free(root);
    return a;
}
static bool live_backend(const bs_options *o)
{
    return !strcmp(o->backend, "live") || (!strcmp(o->backend, "auto") && o->instance);
}
int main(int argc, char **argv)
{
    const char *entry = argc > 0 && argv[0] ? strrchr(argv[0], '/') : NULL;
    entry = entry ? entry + 1 : argc > 0 && argv[0] ? argv[0] : BS_APP_NAME;
    bool tui_entry = BS_TUI_NAME[0] && !strcmp(entry, BS_TUI_NAME);
    char **entry_arguments = NULL;
    signal(SIGPIPE, SIG_IGN);
    if (curl_global_init(CURL_GLOBAL_DEFAULT)) {
        fputs(BS_APP_NAME ": curl initialization failed\n", stderr);
        return BS_IO;
    }
    bs_error e = {0};
    bs_options o = {.backend = "auto", .format = "text", .color = "auto", .timeout_ms = 10000};
    json_t *result = NULL, *tabs = NULL, *cookies = NULL, *source = NULL, *bundles = NULL;
    char *profile = NULL, *selected_url = NULL, *selected_context = NULL;
    char *browser = NULL, *selected_tab = NULL;
    bs_tab_metadata selected_binding = {0};
    double start = bs_now(), profile_ms = 0, tabs_ms = 0, cookies_ms = 0, classify_ms = 0;
    int pos = 0, rc = 0;
    if (argc == 1 && !tui_entry) {
        help_usage(stdout, NULL, bs_ux_color(&o, STDOUT_FILENO));
        goto done;
    }
    if (argc > 1 && !strcmp(argv[1], "__complete")) {
        if (tui_entry) {
            int words = argc > 2 ? argc - 1 : 2;
            entry_arguments = calloc((size_t)words + 1, sizeof *entry_arguments);
            if (!entry_arguments) {
                bs_fail(&e, BS_IO, "Cannot allocate TUI completion context");
                goto error;
            }
            entry_arguments[0] = "tui";
            if (argc > 2)
                for (int i = 2; i < argc; ++i)
                    entry_arguments[i - 1] = argv[i];
            else
                entry_arguments[1] = "";
            rc = bs_complete_words(words, entry_arguments, stdout, &e);
        } else
            rc = bs_complete_words(argc - 2, argv + 2, stdout, &e);
        goto done;
    }
    if (tui_entry && (argc < 2 || strcmp(argv[1], "completion"))) {
        entry_arguments = calloc((size_t)argc + 2, sizeof *entry_arguments);
        if (!entry_arguments) {
            bs_fail(&e, BS_IO, "Cannot allocate TUI entry arguments");
            goto error;
        }
        entry_arguments[0] = argv[0];
        entry_arguments[1] = "tui";
        for (int i = 1; i < argc; ++i)
            entry_arguments[i + 1] = argv[i];
        argv = entry_arguments;
        ++argc;
    }
    if (!parse(argc, argv, &o, &pos, &e))
        goto error;
    if (pos < 0)
        goto done;
    bool explicit_command = pos < argc;
    const char *cmd = explicit_command ? argv[pos++] : "extract";
    if (!strcmp(cmd, "help")) {
        if (pos + 1 < argc || (pos < argc && !bs_command_exists(argv[pos]))) {
            bs_fail(&e, BS_USAGE, "Unknown help command; try " BS_APP_NAME " help session");
            goto error;
        }
        help(stdout, pos < argc ? argv[pos] : NULL, &o);
        goto done;
    }
    if (o.help) {
        if (!bs_command_exists(cmd)) {
            bs_fail(&e, BS_USAGE, "Unknown command; try " BS_APP_NAME " help");
            goto error;
        }
        help(stdout, explicit_command ? cmd : NULL, &o);
        goto done;
    }
    o.command = cmd;
    if (!strcmp(cmd, "tui")) {
        if (pos != argc) {
            bs_fail(&e, BS_USAGE, "tui accepts scope options, not positional arguments");
            goto error;
        }
        rc = bs_tui_run(&o, &e);
        if (e.code)
            goto error;
        goto done;
    }
    if (!strcmp(cmd, "completion")) {
        if (pos + 1 != argc) {
            bs_fail(&e, BS_USAGE, "completion requires bash, zsh or fish");
            goto error;
        }
        rc = bs_completion(argv[pos], stdout, &e);
        if (e.code)
            goto error;
        goto done;
    }
#ifdef __APPLE__
    /* Reject unavailable capabilities before profile, manifest, or runtime IO. */
    if (!strcmp(cmd, "browser") || o.instance || !strcmp(o.backend, "live")) {
        bs_fail(&e, BS_UNSUPPORTED,
                "Managed live is not implemented on experimental Darwin; use Firefox or Chrome offline");
        goto error;
    }
#endif
    if (!strcmp(cmd, "browser")) {
        if (pos >= argc) {
            bs_fail(&e, BS_USAGE, "browser requires launch or stop");
            goto error;
        }
        const char *action = argv[pos++];
        if (!strcmp(action, "launch")) {
            if (pos < argc) {
                if (o.browser && strcmp(o.browser, argv[pos])) {
                    bs_fail(&e, BS_USAGE, "Conflicting browser selections");
                    goto error;
                }
                o.browser = argv[pos++];
            }
            if (!o.browser || !enum_ok(o.browser, "firefox", "chrome", NULL) || pos != argc) {
                bs_fail(&e, BS_USAGE, "browser launch requires firefox or chrome");
                goto error;
            }
            result = bs_browser_launch(&o, &e);
        } else if (!strcmp(action, "stop") && pos == argc)
            result = bs_browser_stop(&o, &e);
        else {
            bs_fail(&e, BS_USAGE, "Unknown browser action or extra argument");
            goto error;
        }
        if (!result)
            goto error;
        if (!emit(result, &o, &e)) {
            if (!strcmp(action, "launch")) {
                bs_options cleanup = o;
                cleanup.instance = bs_str(result, "instance");
                cleanup.timeout_ms = 10000;
                bs_error cleanup_error = {0};
                json_t *stopped = bs_browser_stop(&cleanup, &cleanup_error);
                if (!stopped)
                    fprintf(stderr,
                            BS_APP_NAME
                            ": cleanup also failed; stop managed instance %s explicitly\n",
                            cleanup.instance);
                json_decref(stopped);
            }
            goto error;
        }
        if (!strcmp(action, "launch")) {
            json_t *ids = json_array();
            json_array_append(ids, result);
            cache_ids("instances", ids);
            json_decref(ids);
        }
        goto done;
    }
    bool preset = !strcmp(cmd, "session") || !strcmp(cmd, "cookies");
    bool simple =
        preset || !strcmp(cmd, "tabs") || !strcmp(cmd, "urls") || !strcmp(cmd, "profiles");
    if (preset && pos < argc && pos + 1 == argc && !o.url) {
        o.url = argv[pos++];
        bs_url parsed;
        if (!bs_url_parse(o.url, &parsed, &e))
            goto error;
        bs_url_free(&parsed);
    }
    if (pos != argc) {
        bs_fail(&e, BS_USAGE,
                "Unexpected or duplicate URL; try " BS_APP_NAME " session https://example.test/");
        goto error;
    }
    if (!bs_command_exists(cmd)) {
        bs_fail(&e, BS_USAGE,
                "Unknown command; try " BS_APP_NAME " tabs or " BS_APP_NAME " help session");
        goto error;
    }
    if (preset) {
        if (o.fetch || o.all || o.cookies || o.session) {
            bs_fail(&e, BS_USAGE,
                    "Do not mix session/cookies with -f/-a/-c/-s; use legacy extract instead");
            goto error;
        }
        o.fetch = !strcmp(cmd, "session");
        o.session = o.fetch;
        o.all = !o.fetch;
        o.cookies = o.all;
        if (!o.url && !o.tab && !o.pick) {
            bs_fail(&e, BS_USAGE,
                    "Target required; try " BS_APP_NAME
                    " session https://example.test/ or session --pick");
            goto error;
        }
    }
    if (o.name && strcmp(cmd, "cookies")) {
        bs_fail(&e, BS_USAGE,
                "--name is only valid for cookies; try " BS_APP_NAME
                " cookies URL --name sessionid");
        goto error;
    }
    if (o.pick && (!preset || o.url || o.tab)) {
        bs_fail(&e, BS_USAGE, "--pick requires session/cookies without a URL or --tab");
        goto error;
    }
    if (o.pick && (!isatty(STDIN_FILENO) || !isatty(STDERR_FILENO))) {
        bs_fail(&e, BS_USAGE,
                "--pick requires TTY stdin and stderr; use --url URL or --tab REF in scripts");
        goto error;
    }
    if (simple && !o.browser) {
        if (o.instance) {
            browser = bs_instance_browser(&o, &e);
            if (!browser)
                goto error;
            o.browser = browser;
        } else
            o.browser = "firefox";
    }
    if (!o.browser) {
        bs_fail(&e, BS_USAGE, "--browser is required");
        goto error;
    }
    bool live = live_backend(&o);
    if (!strcmp(cmd, "profiles")) {
        if (!strcmp(o.browser, "chrome") && !live) {
            result = bs_chrome_profiles(&e);
            if (!result)
                goto error;
            cache_ids("profiles", result);
            if (!strcmp(o.backend, "auto")) {
#ifndef __APPLE__
                json_t *managed = managed_profiles(&o, &e);
                if (!managed)
                    goto error;
                cache_ids("instances", managed);
                json_array_extend(result, managed);
                json_decref(managed);
#endif
            }
        } else {
            result = !live ? bs_ff_profiles(&e) : managed_profiles(&o, &e);
            if (result)
                cache_ids(live ? "instances" : "profiles", result);
        }
        if (!result)
            goto error;
        if (!emit(result, &o, &e))
            goto error;
        goto done;
    }
    if (strcmp(cmd, "tabs") && strcmp(cmd, "urls") && !preset && strcmp(cmd, "doctor") &&
        strcmp(cmd, "extract")) {
        bs_fail(&e, BS_USAGE, "Unknown command");
        goto error;
    }
    if (!strcmp(cmd, "extract") && (!o.fetch && !o.all)) {
        bs_fail(&e, BS_USAGE, "Extraction requires --fetch or --all");
        goto error;
    }
    if (!strcmp(cmd, "extract") && !o.tab && !o.url) {
        bs_fail(&e, BS_USAGE, "Extraction requires --tab or --url");
        goto error;
    }
    if (!o.cookies && !o.session)
        o.session = true;
    if (!live && !strcmp(o.browser, "chrome")) {
        if (!strcmp(cmd, "doctor")) {
            if (o.profile) {
                profile = bs_chrome_profile(o.profile, &e);
                if (!profile)
                    goto error;
                o.profile = profile;
            }
            result = bs_chrome_offline_doctor(&o, &e);
            if (!result)
                goto error;
            o.redact = true;
            if (!emit(result, &o, &e))
                goto error;
            goto done;
        }
        if ((!preset && strcmp(cmd, "extract")) || o.tab || o.pick) {
            bs_fail(&e, BS_UNSUPPORTED,
                    "Chrome offline requires an explicit --url; saved tabs are unsupported");
            goto error;
        }
        profile = bs_chrome_profile(o.profile, &e);
        if (!profile)
            goto error;
        o.profile = profile;
        if (o.context && strcmp(o.context, "default")) {
            bs_fail(&e, BS_USAGE,
                    "Chrome offline context is the explicitly selected profile (default)");
            goto error;
        }
        o.context = "default";
    }
    double stage = bs_now();
    if (!live && !strcmp(o.browser, "firefox")) {
        profile = simple && !o.profile ? bs_ff_default_profile(&e) : bs_ff_profile(o.profile, &e);
        if (!profile && o.pick && !o.profile && e.code == BS_USAGE) {
            memset(&e, 0, sizeof e);
            json_t *profiles = bs_ff_profiles(&e);
            char *selection = profiles ? bs_ux_pick(profiles, true, &e) : NULL;
            json_decref(profiles);
            if (selection) {
                profile = bs_ff_profile(selection, &e);
                free(selection);
            }
        }
        if (!profile)
            goto error;
    }
    profile_ms = (bs_now() - stage) * 1000;
    if (!strcmp(cmd, "doctor")) {
        result = live ? bs_live_doctor(&o, &e) : bs_ff_doctor(profile, &e);
        if (!result)
            goto error;
        o.redact = true;
        if (!emit(result, &o, &e))
            goto error;
        goto done;
    }
    stage = bs_now();
    if (!strcmp(cmd, "tabs") || !strcmp(cmd, "urls") || o.tab || o.pick) {
        tabs = live ? bs_live_tabs(&o, &e) : bs_ff_tabs(profile, &e);
        if (!tabs)
            goto error;
        /* Scope metadata listings / aliases, but never hide a duplicate formal
         * ID before the ID-first selection below. Live IDs are always opaque. */
        if (o.context && !live && (!o.tab || bs_tab_short_ref(o.tab)))
            for (size_t i = json_array_size(tabs); i > 0; i--) {
                bool keep;
                {
                    bs_tab_metadata view;
                    if (!bs_tab_decode(json_array_get(tabs, i - 1), &view, &e))
                        goto error;
                    keep = bs_tab_matches(&view, &(bs_tab_query){.context = o.context});
                }
                if (!keep)
                    json_array_remove(tabs, i - 1);
            }
        if (!live && !bs_ux_refs(tabs, profile, &o, !strcmp(cmd, "tabs"), &e))
            goto error;
        tabs_ms = (bs_now() - stage) * 1000;
        if (!strcmp(cmd, "tabs")) {
            cache_ids("tabs", tabs);
            result = tabs;
            tabs = NULL;
            if (!emit(result, &o, &e))
                goto error;
            goto done;
        }
        if (o.pick) {
            selected_tab = bs_ux_pick(tabs, false, &e);
            if (!selected_tab)
                goto error;
            /* Reload metadata after the interaction, before any value acquisition. */
            json_t *fresh = live ? bs_live_tabs(&o, &e) : bs_ff_tabs(profile, &e);
            if (!fresh)
                goto error;
            bs_tab_batch before = {0}, after = {0};
            bool stable = false;
            if (bs_tab_batch_decode(tabs, &before, &e) &&
                bs_tab_batch_decode(fresh, &after, &e)) {
                bs_tab_selection chosen = bs_tab_select(
                    before.items, before.count, &(bs_tab_query){.id = selected_tab});
                stable = chosen.status == BS_TAB_OK &&
                         bs_tab_revalidate(&before.items[chosen.index], after.items,
                                           after.count).status == BS_TAB_OK;
            }
            bs_tab_batch_free(&before);
            bs_tab_batch_free(&after);
            if (!stable) {
                json_decref(fresh);
                if (!e.code)
                    bs_fail(&e, BS_SOURCE, "Selected tab changed; run session --pick again");
                goto error;
            }
            json_decref(tabs);
            tabs = fresh;
            o.tab = selected_tab;
        } else if (o.tab && !live) {
            selected_tab = bs_ux_resolve(o.tab, tabs, profile, &o, &e);
            if (!selected_tab)
                goto error;
            o.tab = selected_tab;
        }
        if (!strcmp(cmd, "urls") && !o.tab) {
            result = json_array();
            size_t index;
            json_t *item;
            json_array_foreach(tabs, index, item) json_array_append_new(
                result, json_string(o.redact ? "[redacted]" : bs_str(item, "url")));
            if (!emit(result, &o, &e))
                goto error;
            goto done;
        }
        bs_tab_batch decoded = {0};
        if (!bs_tab_batch_decode(tabs, &decoded, &e))
            goto error;
        /* Formal IDs are opaque. Establish uniqueness before checking scope. */
        bs_tab_selection chosen =
            bs_tab_select(decoded.items, decoded.count, &(bs_tab_query){.id = o.tab});
        bs_tab_metadata found = {0};
        if (chosen.status == BS_TAB_OK)
            found = decoded.items[chosen.index];
        bs_tab_batch_free(&decoded);
        if (chosen.status != BS_TAB_OK) {
            bs_fail(&e, BS_SOURCE, chosen.status == BS_TAB_AMBIGUOUS
                                       ? "Ambiguous tab ID"
                                       : "Tab ID is absent or stale; run tabs again");
            goto error;
        }
        if (!bs_tab_matches(&found, &(bs_tab_query){.url = o.url})) {
            bs_fail(&e, BS_SOURCE, "Tab URL changed or does not match --url");
            goto error;
        }
        if (!bs_tab_matches(&found, &(bs_tab_query){.context = o.context})) {
            bs_fail(&e, BS_SOURCE, "Tab context does not match --context");
            goto error;
        }
        if (!bs_tab_binding_usable(&found) || (!live && !found.context)) {
            bs_fail(&e, BS_SOURCE, "Selected tab has incomplete binding metadata");
            goto error;
        }
        if (live) {
            selected_binding = found;
            o.tab_binding = &selected_binding;
        }
        selected_url = strdup(found.url);
        selected_context = found.context ? strdup(found.context) : NULL;
        if (!selected_url || (found.context && !selected_context)) {
            bs_fail(&e, BS_IO, "Out of memory");
            goto error;
        }
        o.url = selected_url;
        if (selected_context)
            o.context = selected_context;
        if (!strcmp(cmd, "urls")) {
            result = json_pack("[s]", o.redact ? "[redacted]" : o.url);
            if (!emit(result, &o, &e))
                goto error;
            goto done;
        }
        bs_url p;
        if (!bs_url_parse(o.url, &p, &e))
            goto error;
        bs_url_free(&p);
    }
    if (!live && !o.context)
        o.context = "0";
    stage = bs_now();
    cookies = live ? bs_live_cookies(&o, o.url, &source, &e)
              : !strcmp(o.browser, "chrome")
                  ? bs_chrome_offline_cookies(o.profile, &o, o.url, &source, &e)
                  : bs_ff_cookies(profile, &o, o.url, &source, &e);
    if (!cookies)
        goto error;
    cookies_ms = (bs_now() - stage) * 1000;
    bs_url scope_url;
    if (!bs_url_parse(o.url, &scope_url, &e))
        goto error;
    bs_cookie_query query = {&scope_url, o.context, o.name};
    json_t *selected = bs_cookie_select(cookies, &query, (double)time(NULL), &e);
    bs_url_free(&scope_url);
    if (!selected)
        goto error;
    json_decref(cookies);
    cookies = selected;
    stage = bs_now();
    bundles = (o.fetch || o.session) ? bs_session_select(&cookies, &o, &e) : json_array();
    if (!bundles)
        goto error;
    classify_ms = (bs_now() - stage) * 1000;
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    result = json_pack("{s:i,s:s,s:s,s:s,s:s,s:s,s:s,s:s,s:O,s:s,s:i,s:O,s:[]}", "schema_version",
                       1, "tool_version", BSESS_VERSION, "browser", o.browser, "backend",
                       live ? "live" : "offline", "url", o.url, "context",
                       o.context ? o.context : "unknown", "profile",
                       profile     ? profile
                       : o.profile ? o.profile
                                   : "managed",
                       "mode", o.fetch ? "fetch" : "all", "source", source ? source : json_null(),
                       "validation", "not-tested; candidates only", "count",
                       (int)json_array_size(cookies), "top_level_site", json_null(), "limitations");
    if (!result) {
        bs_fail(&e, BS_IO, "Cannot allocate result");
        goto error;
    }
    if (o.top_level_site)
        json_object_set_new(result, "top_level_site", json_string(o.top_level_site));
    json_t *limits = json_object_get(result, "limitations");
    json_array_append_new(limits,
                          json_string("No authenticated requests, token refresh, DOM, browser "
                                      "storage or Authorization headers are collected."));
    json_array_append_new(
        limits,
        json_string("SameSite/request eligibility and server acceptance are not validated."));
    if (!live && !strcmp(o.browser, "firefox"))
        json_array_append_new(
            limits,
            json_string(
                "Only disk-persisted Firefox records; memory-only/private cookies may be absent."));
    if (!live && !strcmp(o.browser, "chrome"))
        json_array_append_new(
            limits, json_string("Only disk-persisted Chrome records; unflushed, memory-only and "
                                "private cookies may be absent; offline state may be stale."));
    if (o.cookies)
        json_object_set(result, "cookies", cookies);
    if (o.session)
        json_object_set(result, "sessions", bundles);
    json_object_set_new(result, "timings_ms",
                        json_pack("{s:f,s:f,s:f,s:f,s:f}", "profile", profile_ms, "tabs", tabs_ms,
                                  "cookie_acquisition", cookies_ms, "classification", classify_ms,
                                  "before_render", (bs_now() - start) * 1000));
    json_object_set_new(
        result, "process_usage",
        json_pack("{s:I,s:f,s:f}", "peak_rss_kib", bs_peak_rss_kib(usage.ru_maxrss), "cpu_user_ms",
                  (double)usage.ru_utime.tv_sec * 1000 + (double)usage.ru_utime.tv_usec / 1000,
                  "cpu_system_ms",
                  (double)usage.ru_stime.tv_sec * 1000 + (double)usage.ru_stime.tv_usec / 1000));
    if (!emit(result, &o, &e))
        goto error;
    goto done;
error:
    rc = e.code ? e.code : BS_IO;
    fputs(BS_APP_NAME ": ", stderr);
    bs_ux_escape(stderr, *e.message ? e.message : "operation failed");
    fputc('\n', stderr);
done:
    free(entry_arguments);
    if (e.code && rc == 0) {
        rc = e.code;
        fputs(BS_APP_NAME ": ", stderr);
        bs_ux_escape(stderr, e.message);
        fputc('\n', stderr);
    }
    json_decref(result);
    json_decref(tabs);
    json_decref(cookies);
    json_decref(source);
    json_decref(bundles);
    free(profile);
    free(selected_url);
    free(selected_context);
    free(browser);
    free(selected_tab);
    curl_global_cleanup();
    return rc;
}
