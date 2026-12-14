#include "bsess.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Chrome revision 0cefb18236a23db1ebb6b2bc040fbbaf8cbe759e:
 * components/os_crypt/common/keychain_password_mac.mm. Only the existing-item
 * read is supported, never Chrome's missing-item creation path. */
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    unsigned references;
    bool read_secret, done, queried;
    OSStatus os_status;
    int failure;
    const char *status, *reason;
    bs_secret secret;
} key_request;

void bs_secret_clear(bs_secret *secret)
{
    if (!secret)
        return;
    if (secret->data) {
        OPENSSL_cleanse(secret->data, secret->size);
        free(secret->data);
    }
    *secret = (bs_secret){0};
}

static void request_release(key_request *request)
{
    pthread_mutex_lock(&request->mutex);
    bool last = --request->references == 0;
    pthread_mutex_unlock(&request->mutex);
    if (last) {
        bs_secret_clear(&request->secret);
        pthread_cond_destroy(&request->condition);
        pthread_mutex_destroy(&request->mutex);
        free(request);
    }
}

static void request_fail(key_request *request, int code, const char *status, const char *reason)
{
    request->failure = code;
    request->status = status;
    request->reason = reason;
}

static void keychain_error(key_request *request)
{
    switch (request->os_status) {
    case errSecItemNotFound:
        request_fail(request, BS_SOURCE, "missing", "chrome-keychain-item-missing");
        break;
    case errSecInteractionNotAllowed:
        /* This code alone does not distinguish a locked store from an ACL
         * requiring user interaction. Do not invent a more specific state. */
        request_fail(request, BS_PERMISSION, "interaction-required",
                     "keychain-locked-or-user-authorization-required");
        break;
    case errSecAuthFailed:
    case errSecUserCanceled:
        request_fail(request, BS_PERMISSION, "permission-denied", "keychain-access-denied");
        break;
    case errSecNotAvailable:
        request_fail(request, BS_UNSUPPORTED, "unavailable", "keychain-service-unavailable");
        break;
    default:
        request_fail(request, BS_PROTOCOL, "protocol-error", "keychain-query-failed");
        break;
    }
}

static void *keychain_worker(void *opaque)
{
    key_request *request = opaque;
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFTypeRef result = NULL;
    if (!query) {
        request_fail(request, BS_IO, "allocation-failed", "cannot-allocate-keychain-query");
        goto done;
    }
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, CFSTR("Chrome Safe Storage"));
    CFDictionarySetValue(query, kSecAttrAccount, CFSTR("Chrome"));
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
    /* Never prompt, unlock a keychain, alter ACLs, or approve access. The
     * existing item must already be accessible through normal OS policy. */
    CFDictionarySetValue(query, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
    CFDictionarySetValue(query, kSecReturnData, request->read_secret ? kCFBooleanTrue : kCFBooleanFalse);
    CFDictionarySetValue(query, kSecReturnAttributes,
                         request->read_secret ? kCFBooleanFalse : kCFBooleanTrue);
    request->queried = true;
    request->os_status = SecItemCopyMatching(query, &result);
    if (request->os_status != errSecSuccess) {
        keychain_error(request);
        goto done;
    }
    if (!result || CFGetTypeID(result) !=
                       (request->read_secret ? CFDataGetTypeID() : CFDictionaryGetTypeID())) {
        request_fail(request, BS_PROTOCOL, "protocol-error", "invalid-keychain-reply");
        goto done;
    }
    if (request->read_secret) {
        CFIndex size = CFDataGetLength((CFDataRef)result);
        const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)result);
        /* Application safety bound, not a Chrome format compatibility claim. */
        if (size <= 0 || size > 65536 || !bytes) {
            request_fail(request, BS_SOURCE, "invalid-item", "empty-or-oversized-keychain-item");
            goto done;
        }
        request->secret.data = malloc((size_t)size);
        if (!request->secret.data) {
            request_fail(request, BS_IO, "allocation-failed", "cannot-allocate-keychain-result");
            goto done;
        }
        request->secret.size = (size_t)size;
        memcpy(request->secret.data, bytes, request->secret.size);
    }
    request->status = request->read_secret ? "ready" : "available";
    request->reason = request->read_secret ? "chrome-secret-read" : "chrome-item-metadata-found";
done:
    if (result)
        CFRelease(result);
    if (query)
        CFRelease(query);
    pthread_mutex_lock(&request->mutex);
    request->done = true;
    pthread_cond_signal(&request->condition);
    pthread_mutex_unlock(&request->mutex);
    request_release(request);
    return NULL;
}

static bool key_run(const bs_options *options, bs_secret *secret, json_t **diagnostic, bs_error *error)
{
    const char *status = "unavailable", *reason = "key-store-not-checked";
    int failure = 0;
    OSStatus os_status = errSecSuccess;
    bool status_known = false;
    if (error)
        memset(error, 0, sizeof *error);
    if (secret)
        *secret = (bs_secret){0};
    if (diagnostic)
        *diagnostic = NULL;
    if (!options || options->timeout_ms < 1 || options->timeout_ms > 120000 ||
        (options->key_store && strcmp(options->key_store, "auto") &&
         strcmp(options->key_store, "keychain"))) {
        status = "invalid-option";
        reason = "macos-key-store-requires-auto-or-keychain-and-valid-timeout";
        failure = BS_USAGE;
        goto done;
    }
    double deadline = bs_now() + (double)options->timeout_ms / 1000.0;
    key_request *request = calloc(1, sizeof *request);
    if (!request) {
        failure = BS_IO;
        reason = "cannot-allocate-keychain-request";
        goto done;
    }
    if (pthread_mutex_init(&request->mutex, NULL)) {
        free(request);
        failure = BS_IO;
        reason = "cannot-initialize-keychain-request";
        goto done;
    }
    if (pthread_cond_init(&request->condition, NULL)) {
        pthread_mutex_destroy(&request->mutex);
        free(request);
        failure = BS_IO;
        reason = "cannot-initialize-keychain-condition";
        goto done;
    }
    request->references = 1;
    request->read_secret = secret != NULL;
    pthread_attr_t attributes;
    bool attributes_ready = pthread_attr_init(&attributes) == 0;
    pthread_t worker;
    bool started = false;
    if (attributes_ready && !pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED)) {
        request->references = 2;
        started = pthread_create(&worker, &attributes, keychain_worker, request) == 0;
        if (!started)
            request->references = 1;
    }
    if (attributes_ready)
        pthread_attr_destroy(&attributes);
    if (!started) {
        request_release(request);
        failure = BS_IO;
        reason = "cannot-start-keychain-worker";
        goto done;
    }
    pthread_mutex_lock(&request->mutex);
    int waited = 0;
    while (!request->done && !waited) {
        double remaining = deadline - bs_now();
        if (remaining <= 0) {
            waited = ETIMEDOUT;
            break;
        }
        time_t seconds = (time_t)remaining;
        struct timespec relative = {.tv_sec = seconds,
                                    .tv_nsec = (long)((remaining - (double)seconds) * 1e9)};
        waited = pthread_cond_timedwait_relative_np(&request->condition, &request->mutex, &relative);
        if (waited == EINTR)
            waited = 0;
    }
    if (!request->done || bs_now() >= deadline) {
        failure = waited && waited != ETIMEDOUT ? BS_IO : BS_BUSY;
        status = failure == BS_BUSY ? "timeout" : "wait-failed";
        reason = failure == BS_BUSY ? "keychain-deadline-exceeded" : "keychain-wait-failed";
    } else {
        failure = request->failure;
        status = request->status;
        reason = request->reason;
        os_status = request->os_status;
        status_known = request->queried;
        if (!failure && secret) {
            *secret = request->secret;
            request->secret = (bs_secret){0};
        }
    }
    pthread_mutex_unlock(&request->mutex);
    /* A timed-out OS query may still be in flight. Its detached worker owns
     * the remaining reference and wipes/releases any late result itself. */
    request_release(request);
done:
    if (failure)
        bs_fail(error, failure, "Chrome key storage: %s", reason);
    if (diagnostic) {
        *diagnostic = json_pack("{s:s,s:s,s:s,s:b,s:o}", "status", status, "provider", "keychain",
                                "reason", reason, "authorization_verified", !failure && secret != NULL,
                                "os_status", status_known ? json_integer((json_int_t)os_status) : json_null());
        if (!*diagnostic) {
            failure = BS_IO;
            bs_fail(error, BS_IO, "Cannot allocate key storage diagnostic");
        }
    }
    if (failure && secret)
        bs_secret_clear(secret);
    return failure == 0;
}

json_t *bs_key_store_probe(const bs_options *options, bs_error *error)
{
    json_t *diagnostic = NULL;
    key_run(options, NULL, &diagnostic, error);
    return diagnostic;
}

bool bs_key_store_read(const bs_options *options, bs_secret *secret, json_t **diagnostic, bs_error *error)
{
    if (!secret) {
        if (diagnostic)
            *diagnostic = NULL;
        bs_fail(error, BS_USAGE, "Secret output is required");
        return false;
    }
    return key_run(options, secret, diagnostic, error);
}
