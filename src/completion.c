#include "bsess.h"
#include "bsess_platform.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* This registry is shared by getopt_long in main and all shell completions.
 * Choice lists contain space-separated, static ASCII identifiers only. */
static const bs_optdef options[] = {
    {"fetch", 'f', false, NULL, "Extract authentication-related candidates"},
    {"all", 'a', false, NULL, "Select all records within the explicit scope"},
    {"cookie", 'c', false, NULL, "Output cookie records"},
    {"session", 's', false, NULL, "Output candidate session bundles"},
    {"browser", 'b', true, "firefox chrome", "Select a browser"},
    {"profile", 0, true, NULL, "Select a profile ID or path"},
    {"tab", 0, true, NULL, "Select a tab reference"},
    {"url", 0, true, NULL, "Select a target URL"},
    {"context", 0, true, NULL, "Select a browser context"},
    {"top-level-site", 0, true, NULL, "Specify the top-level site"},
    {"instance", 0, true, NULL, "Select a managed instance"},
    {"backend", 0, true, "auto offline live", "Select a backend"},
    {"format", 0, true, "text json ndjson", "Select the output format"},
    {"json", 0, false, NULL, "Alias for --format json"},
    {"color", 0, true, "auto always never", "Color human output (default: auto)"},
    {"pick", 0, false, NULL, "Explicit metadata-only TTY profile/tab picker"},
    {"name", 0, true, NULL, "Filter cookies by exact name; retain all matching scopes"},
    {"output", 0, true, NULL, "Write a new output file"},
    {"redact", 0, false, NULL, "Hide secret values"},
    {"binary", 0, true, NULL, "Specify a browser executable"},
    {"patterns", 0, true, NULL, "Specify a rule file"},
#ifdef __APPLE__
    {"key-store", 0, true, "auto keychain", "Select the normal OS key store"},
#else
    {"key-store", 0, true, "auto secret-service kwallet", "Select the normal OS key store"},
#endif
    {"headless", 0, false, NULL, "Launch without a browser window"},
    {"temporary", 0, false, NULL, "Use a temporary managed profile"},
    {"timeout-ms", 0, true, NULL, "Set the operation timeout in milliseconds"},
    {"help", 'h', false, NULL, "Show help"},
    {"version", 'v', false, NULL, "Show the version"}};

typedef enum { ROOT, BROWSER, LAUNCH, STOP, COMPLETION, TUI, OTHER } command_state;

typedef struct {
    const char *name;
    command_state parent, next;
} command_def;

static const command_def commands[] = {
    {"profiles", ROOT, OTHER},  {"tabs", ROOT, OTHER},       {"urls", ROOT, OTHER},
    {"session", ROOT, OTHER},   {"cookies", ROOT, OTHER},    {"extract", ROOT, OTHER},
    {"help", ROOT, ROOT},       {"doctor", ROOT, OTHER},     {"completion", ROOT, COMPLETION},
    {"browser", ROOT, BROWSER}, {"launch", BROWSER, LAUNCH}, {"stop", BROWSER, STOP},
    {"tui", ROOT, TUI}};

static bool tui_option(const bs_optdef *definition)
{
    static const char *const allowed[] = {"browser",  "profile",   "instance",   "backend",
                                          "tab",      "url",       "context",    "top-level-site",
                                          "patterns", "key-store", "timeout-ms", "color",
                                          "redact",   "help",      "version"};
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; ++i)
        if (!strcmp(definition->name, allowed[i]))
            return true;
    return false;
}

const bs_optdef *bs_option_registry(size_t *count)
{
    if (count)
        *count = sizeof(options) / sizeof(options[0]);
    return options;
}

bool bs_command_exists(const char *name)
{
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        if (commands[i].parent == ROOT && !strcmp(commands[i].name, name))
            return true;
    return false;
}

static const bs_optdef *long_option(const char *name, size_t length)
{
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i)
        if (strlen(options[i].name) == length && memcmp(options[i].name, name, length) == 0)
            return &options[i];
    return NULL;
}

static const bs_optdef *short_option(char name)
{
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i)
        if (options[i].short_name && options[i].short_name == (int)name)
            return &options[i];
    return NULL;
}

static bool starts_with(const char *value, const char *prefix)
{
    return strncmp(value, prefix, strlen(prefix)) == 0;
}

static void choices(FILE *out, const char *list, const char *current, const char *prefix,
                    size_t prefix_length)
{
    if (!list)
        return;
    size_t current_length = strlen(current);
    while (*list) {
        const char *end = strchr(list, ' ');
        size_t length = end ? (size_t)(end - list) : strlen(list);
        if (length >= current_length && memcmp(list, current, current_length) == 0) {
            if (prefix_length)
                (void)fwrite(prefix, 1, prefix_length, out);
            (void)fwrite(list, 1, length, out);
            (void)fputc('\n', out);
        }
        if (!end)
            break;
        list = end + 1;
    }
}

static int output_status(FILE *out, bs_error *e)
{
    if (ferror(out)) {
        bs_fail(e, BS_IO, "Cannot write shell completion output");
        return BS_IO;
    }
    return 0;
}

/* Writer contract (explicit profiles/tabs/launch operations only):
 *   <runtime>/metadata-cache.json, atomic rename, regular owned 0600 file,
 *   within an owned 0700 runtime directory.
 *   {"schema_version":1,"updated_at":UNIX_SECONDS,
 *    "profiles":["ID"],"tabs":["ID"],"instances":["ID"]}
 * Maximum size: 1 MiB; maximum 4096 IDs per array; age: 0..300 seconds.
 * IDs are 1..256 ASCII bytes from [A-Za-z0-9_.:-], excluding "." and "..".
 * Paths, URLs, titles, values, descriptions, and executable shell text are not
 * valid IDs. Missing/untrusted/stale data fails closed without diagnostics.
 * This reader must never call bs_runtime_root(): that helper creates directories.
 */
#define METADATA_LIMIT (1024u * 1024u)
#define METADATA_TTL 300
#define METADATA_IDS 4096u

static int completion_runtime(void)
{
    bs_error ignored = {0};
    return bs_runtime_open(false, NULL, &ignored);
}

static json_t *completion_metadata(void)
{
    int directory = completion_runtime();
    if (directory < 0)
        return NULL;
    int fd =
        openat(directory, "metadata-cache.json", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    (void)close(directory);
    if (fd < 0)
        return NULL;
    struct stat before, after;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_uid != geteuid() ||
        (before.st_mode & 0077) || before.st_nlink != 1 || before.st_size <= 0 ||
        before.st_size > (off_t)METADATA_LIMIT) {
        (void)close(fd);
        return NULL;
    }
    size_t size = (size_t)before.st_size;
    char *buffer = malloc(size + 1);
    if (!buffer) {
        (void)close(fd);
        return NULL;
    }
    size_t used = 0;
    bool valid = true;
    while (used < size + 1) {
        ssize_t n = read(fd, buffer + used, size + 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            valid = false;
            break;
        }
        if (!n)
            break;
        used += (size_t)n;
    }
    if (fstat(fd, &after) || used != size || before.st_size != after.st_size ||
        !bs_stat_times_equal(&before, &after))
        valid = false;
    (void)close(fd);
    json_t *cache = valid ? json_loadb(buffer, used, JSON_REJECT_DUPLICATES, NULL) : NULL;
    free(buffer);
    if (!json_is_object(cache))
        goto invalid;
    json_t *schema = json_object_get(cache, "schema_version");
    json_t *updated = json_object_get(cache, "updated_at");
    if (!json_is_integer(schema) || json_integer_value(schema) != 1 || !json_is_integer(updated))
        goto invalid;
    time_t now = time(NULL);
    json_int_t stamp = json_integer_value(updated);
    if (now == (time_t)-1 || stamp < 0 || stamp > (json_int_t)now ||
        (json_int_t)now - stamp > METADATA_TTL)
        goto invalid;
    return cache;
invalid:
    json_decref(cache);
    return NULL;
}

static bool metadata_id(const json_t *value)
{
    if (!json_is_string(value))
        return false;
    const char *id = json_string_value(value);
    size_t length = json_string_length(value);
    if (!length || length > 256 || strcmp(id, ".") == 0 || strcmp(id, "..") == 0)
        return false;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == ':' || c == '-'))
            return false;
    }
    return true;
}

static void option_values(FILE *out, const bs_optdef *opt, const char *current, const char *prefix,
                          size_t prefix_length)
{
    if (opt->choices) {
        choices(out, opt->choices, current, prefix, prefix_length);
        return;
    }
    const char *key = NULL;
    if (strcmp(opt->name, "profile") == 0)
        key = "profiles";
    else if (strcmp(opt->name, "tab") == 0)
        key = "tabs";
    else if (strcmp(opt->name, "instance") == 0)
        key = "instances";
    if (!key)
        return;
    json_t *cache = completion_metadata();
    json_t *ids = json_object_get(cache, key);
    if (json_is_array(ids) && json_array_size(ids) <= METADATA_IDS) {
        size_t i;
        json_t *value;
        json_array_foreach(ids, i, value)
        {
            if (metadata_id(value))
                choices(out, json_string_value(value), current, prefix, prefix_length);
        }
    }
    json_decref(cache);
}

/*
 * Internal protocol:
 *   bsess __complete [completed words ...] CURRENT
 * argv excludes both the executable and "__complete". The last argument is the
 * current, shell-unquoted word, including an empty argument at a word boundary.
 * With argc == 0, the current word is implicitly empty.
 *
 * Full context is intentional: [previous,current,command] cannot distinguish an
 * option value named "browser", an earlier "--", or launch's consumed browser.
 * Output is one candidate per line, without shell quoting or descriptions.
 * Dynamic IDs come only from the private, bounded metadata cache above.
 * No profile enumeration, cookie, URL, browser, or network access occurs.
 * Never replace this cache with profile enumeration or file completion.
 */
int bs_complete_words(int argc, char **argv, FILE *out, bs_error *e)
{
    if (argc < 0 || (argc && !argv) || !out) {
        bs_fail(e, BS_USAGE, "Invalid completion arguments");
        return BS_USAGE;
    }
    for (int i = 0; i < argc; ++i) {
        if (!argv[i]) {
            bs_fail(e, BS_USAGE, "Invalid completion word");
            return BS_USAGE;
        }
    }
    const char *current = argc ? argv[argc - 1] : "";
    const bs_optdef *pending = NULL;
    command_state state = ROOT;
    for (int i = 0; i + 1 < argc; ++i) {
        const char *word = argv[i];
        if (pending) {
            pending = NULL;
            continue;
        }
        /* Stop even positional completion after the end-of-options delimiter. */
        if (strcmp(word, "--") == 0)
            return 0;
        if (starts_with(word, "--")) {
            const char *equal = strchr(word + 2, '=');
            size_t length = equal ? (size_t)(equal - word - 2) : strlen(word + 2);
            const bs_optdef *opt = long_option(word + 2, length);
            if (opt && opt->argument && !equal)
                pending = opt;
            continue;
        }
        if (word[0] == '-' && word[1]) {
            for (size_t j = 1; word[j]; ++j) {
                const bs_optdef *opt = short_option(word[j]);
                if (!opt)
                    break;
                if (opt->argument) {
                    if (!word[j + 1])
                        pending = opt;
                    break;
                }
            }
            continue;
        }
        command_state next = OTHER;
        for (size_t j = 0; j < sizeof(commands) / sizeof(commands[0]); ++j)
            if (commands[j].parent == state && strcmp(commands[j].name, word) == 0)
                next = commands[j].next;
        state = next;
    }
    if (pending) {
        if (state != TUI || tui_option(pending))
            option_values(out, pending, current, "", 0);
        return output_status(out, e);
    }
    if (starts_with(current, "--")) {
        const char *equal = strchr(current + 2, '=');
        if (equal) {
            const bs_optdef *opt = long_option(current + 2, (size_t)(equal - current - 2));
            if (opt && opt->argument && (state != TUI || tui_option(opt)))
                option_values(out, opt, equal + 1, current, (size_t)(equal - current + 1));
            return output_status(out, e);
        }
    } else if (current[0] == '-' && current[1]) {
        for (size_t j = 1; current[j]; ++j) {
            const bs_optdef *opt = short_option(current[j]);
            if (!opt)
                break;
            if (opt->argument) {
                option_values(out, opt, current + j + 1, current, j + 1);
                return output_status(out, e);
            }
        }
    }
    if (!current[0] || current[0] == '-') {
        for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
            if (state == TUI && !tui_option(&options[i]))
                continue;
            char name[64];
            (void)snprintf(name, sizeof(name), "--%s", options[i].name);
            if (starts_with(name, current))
                (void)fprintf(out, "%s\n", name);
            if (options[i].short_name) {
                char short_name[] = {'-', (char)options[i].short_name, '\0'};
                if (starts_with(short_name, current))
                    (void)fprintf(out, "%s\n", short_name);
            }
        }
    }
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i)
        if (commands[i].parent == state && starts_with(commands[i].name, current))
            (void)fprintf(out, "%s\n", commands[i].name);
    if (state == COMPLETION)
        choices(out, "bash zsh fish", current, "", 0);
    if (state == LAUNCH) {
        const bs_optdef *browser = long_option("browser", 7);
        choices(out, browser->choices, current, "", 0);
    }
    return output_status(out, e);
}

/* Shells only transport words; the C registry owns candidate selection.
 * All expansions carrying user input are quoted/array based, never eval'ed.
 * Disable fallback filename completion, which could expose private filenames. */
static const char unquote_script[] =
    "# Remove shell quoting as text; never expand substitutions or variables.\n"
    "_bsess_unquote() {\n"
    "    local text=$1 result='' quote='' c next i\n"
    "    for ((i=0; i<${#text}; i++)); do\n"
    "        c=${text:$i:1}\n"
    "        if [[ $quote == \"'\" ]]; then\n"
    "            if [[ $c == \"'\" ]]; then quote=''; else result+=$c; fi\n"
    "        elif [[ $c == \\\\ ]]; then\n"
    "            if ((i+1<${#text})); then\n"
    "                next=${text:$((i+1)):1}\n"
    "                if [[ $quote != '\"' || $next == '$' || $next == '`' || $next == '\"' || "
    "$next == \\\\ || $next == $'\\n' ]]; then\n"
    "                    ((i++))\n"
    "                    [[ $next == $'\\n' ]] || result+=$next\n"
    "                else\n"
    "                    result+=$c\n"
    "                fi\n"
    "            else\n"
    "                result+=$c\n"
    "            fi\n"
    "        elif [[ -n $quote && $c == \"$quote\" ]]; then\n"
    "            quote=''\n"
    "        elif [[ -z $quote && ( $c == \"'\" || $c == '\"' ) ]]; then\n"
    "            quote=$c\n"
    "        else\n"
    "            result+=$c\n"
    "        fi\n"
    "    done\n"
    "    REPLY=$result\n"
    "}\n";

static const char bash_script[] =
    "# Install: source <(" BS_APP_NAME " completion bash)\n"
    "_bsess_complete() {\n"
    "    local -a args=() replies=()\n"
    "    local i word last REPLY executable raw_current current colon_prefix colon_split=false\n"
    "    COMPREPLY=()\n"
    "    for ((i=1; i<=COMP_CWORD; i++)); do\n"
    "        word=${COMP_WORDS[i]}\n"
    "        last=$((${#args[@]}-1))\n"
    "        if [[ ( $word == = || $word == : ) && $last -ge 0 ]]; then\n"
    "            args[last]+=$word\n"
    "            [[ $word != : ]] || colon_split=true\n"
    "        elif ((i>1 && last>=0)) && [[ ${COMP_WORDS[i-1]} == = || ${COMP_WORDS[i-1]} == : ]]; "
    "then\n"
    "            args[last]+=$word\n"
    "            [[ ${COMP_WORDS[i-1]} != : ]] || colon_split=true\n"
    "        else\n"
    "            args+=(\"$word\")\n"
    "            colon_split=false\n"
    "        fi\n"
    "    done\n"
    "    for ((i=0; i<${#args[@]}; i++)); do\n"
    "        _bsess_unquote \"${args[i]}\"\n"
    "        args[i]=$REPLY\n"
    "    done\n"
    "    _bsess_unquote \"${COMP_WORDS[0]}\"; executable=$REPLY\n"
    "    _bsess_unquote \"${COMP_WORDS[COMP_CWORD]}\"; raw_current=$REPLY\n"
    "    mapfile -t replies < <(\"$executable\" __complete \"${args[@]}\" 2>/dev/null)\n"
    "    for word in \"${replies[@]}\"; do\n"
    "        current=${args[-1]-}\n"
    "        if [[ ${args[-1]-} == --*=* && $raw_current != --*=* ]]; then\n"
    "            word=${word#*=}\n"
    "            current=${current#*=}\n"
    "        fi\n"
    "        if [[ $colon_split == true && $COMP_WORDBREAKS == *:* && $current == *:* ]]; then\n"
    "            colon_prefix=${current%:*}:\n"
    "            word=${word#\"$colon_prefix\"}\n"
    "        fi\n"
    "        COMPREPLY+=(\"$word\")\n"
    "    done\n"
    "}\n"
    "complete -F _bsess_complete " BS_APP_NAME " " BS_LEGACY_NAME " " BS_TUI_NAME "\n";

static const char zsh_script[] =
    "# Install: source <(" BS_APP_NAME " completion zsh)\n"
    "# Uses zsh's standard completion system (compinit).\n"
    "if (( ! $+functions[compdef] )); then\n"
    "    autoload -Uz compinit\n"
    "    compinit\n"
    "fi\n"
    "_bsess_complete() {\n"
    "    local -a args=() candidates=()\n"
    "    local word REPLY executable\n"
    "    for word in \"${(@)words[2,CURRENT]}\"; do\n"
    "        _bsess_unquote \"$word\"\n"
    "        args+=(\"$REPLY\")\n"
    "    done\n"
    "    _bsess_unquote \"${words[1]}\"; executable=$REPLY\n"
    "    candidates=(\"${(@f)$(\"$executable\" __complete \"${args[@]}\" 2>/dev/null)}\")\n"
    "    if (( ${#candidates} )) && [[ -n ${candidates[1]} ]]; then\n"
    "        compadd -a candidates\n"
    "    fi\n"
    "}\n"
    "compdef _bsess_complete " BS_APP_NAME " " BS_LEGACY_NAME " " BS_TUI_NAME "\n";

static const char fish_script[] =
    "# Install: " BS_APP_NAME " completion fish | source\n"
    "function __bsess_complete\n"
    "    set -l words (commandline -opc)\n"
    "    set -l current (commandline -ct)\n"
    "    set -l decoded (string unescape -- \"$current\")\n"
    "    if test (count $decoded) -gt 0\n"
    "        set current \"$decoded\"\n"
    "    else\n"
    "        set current ''\n"
    "    end\n"
    "    command \"$words[1]\" __complete $words[2..-1] \"$current\" 2>/dev/null\n"
    "end\n"
    "complete -c bsess -e\n"
    "complete -c bsess -f -a '(__bsess_complete)'\n"
    "complete -c " BS_APP_NAME " -e\n"
    "complete -c " BS_APP_NAME " -f -a '(__bsess_complete)'\n"
    "if test -n '" BS_TUI_NAME "'\n"
    "    complete -c '" BS_TUI_NAME "' -e\n"
    "    complete -c '" BS_TUI_NAME "' -f -a '(__bsess_complete)'\n"
    "end\n";

int bs_completion(const char *shell, FILE *out, bs_error *e)
{
    const char *script = NULL;
    if (shell && strcmp(shell, "bash") == 0)
        script = bash_script;
    else if (shell && strcmp(shell, "zsh") == 0)
        script = zsh_script;
    else if (shell && strcmp(shell, "fish") == 0)
        script = fish_script;
    if (!script || !out) {
        bs_fail(e, BS_USAGE, "Supported completion shells: bash, zsh, fish");
        return BS_USAGE;
    }
    (void)fputs("# Generated from " BS_APP_NAME "'s shared command/option registry.\n", out);
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
        (void)fprintf(out, "# --%s", options[i].name);
        if (options[i].short_name)
            (void)fprintf(out, " / -%c", options[i].short_name);
        (void)fprintf(out, "%s: %s", options[i].argument ? " VALUE" : "", options[i].help);
        if (options[i].choices)
            (void)fprintf(out, " [%s]", options[i].choices);
        (void)fputc('\n', out);
    }
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i)
        (void)fprintf(out, "# Command: %s%s\n", commands[i].parent == BROWSER ? "browser " : "",
                      commands[i].name);
    if (script == bash_script || script == zsh_script)
        (void)fputs(unquote_script, out);
    (void)fputs(script, out);
    return output_status(out, e);
}
