/* PAM provider for the explicitly enabled Elysium LAN SSH service. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <json-c/json.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { MAX_RECORD = 64 * 1024, MAX_PASSWORD = 1024, HASH_BYTES = 32 };

/* Hold directory descriptors across lookup. Neither a symlink nor a directory
 * writable by another user can substitute another credential database. */
static int trusted_directory(int parent, const char *name)
{
    struct stat st;
    int fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd >= 0 && (fstat(fd, &st) || st.st_uid != 0 || (st.st_mode & 022))) {
        close(fd);
        return -1;
    }
    return fd;
}

static json_object *read_record(int directory, const char *name)
{
    struct stat st;
    json_object *result = NULL;
    int fd = openat(directory, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        st.st_nlink == 1 && !(st.st_mode & 077) && st.st_size > 0 && st.st_size <= MAX_RECORD) {
        char *buffer = malloc((size_t)st.st_size + 1);
        struct json_tokener *parser = json_tokener_new_ex(8);
        if (buffer && parser) {
            size_t count = 0;
            while (count < (size_t)st.st_size) {
                ssize_t n = read(fd, buffer + count, (size_t)st.st_size - count);
                if (n <= 0)
                    break;
                count += (size_t)n;
            }
            char extra;
            if (count == (size_t)st.st_size && read(fd, &extra, 1) == 0 &&
                !memchr(buffer, '\0', count)) {
                buffer[count] = '\0';
                json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
                result = json_tokener_parse_ex(parser, buffer, (int)count + 1);
                if (json_tokener_get_error(parser) != json_tokener_success ||
                    !json_object_is_type(result, json_type_object)) {
                    json_object_put(result);
                    result = NULL;
                }
            }
        }
        if (parser)
            json_tokener_free(parser);
        if (buffer)
            mbedtls_platform_zeroize(buffer, (size_t)st.st_size + 1);
        free(buffer);
    }
    close(fd);
    return result;
}

static const char *string_value(json_object *value)
{
    if (!json_object_is_type(value, json_type_string))
        return NULL;
    const char *s = json_object_get_string(value);
    return strlen(s) == (size_t)json_object_get_string_len(value) ? s : NULL;
}

static const char *field(json_object *obj, const char *name)
{
    return string_value(json_object_object_get(obj, name));
}

static int same(const char *left, const char *right)
{
    return left && strcmp(left, right) == 0;
}

static int64_t integer(json_object *obj, const char *name)
{
    json_object *value = json_object_object_get(obj, name);
    return json_object_is_type(value, json_type_int) ? json_object_get_int64(value) : -1;
}

static int is_admin(json_object *record)
{
    const char *name = field(record, "username");
    json_object *caps = json_object_object_get(record, "capabilities");
    if (json_object_object_length(record) != 7 || integer(record, "schemaVersion") != 1 ||
        !same(field(record, "algorithm"), "pbkdf2-sha256") || !name || !*name ||
        strlen(name) > 64 || !json_object_is_type(caps, json_type_array))
        return 0;
    int admin = 0;
    for (size_t i = 0; i < json_object_array_length(caps); ++i) {
        const char *cap = string_value(json_object_array_get_idx(caps, i));
        if (same(cap, "system.update.write"))
            admin = 1;
        else if (!same(cap, "system.read") && !same(cap, "containers.write") &&
                 !same(cap, "network.read") && !same(cap, "network.write") && !same(cap, "package.write"))
            return 0;
    }
    return admin;
}

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode(const char *hex, unsigned char *out, size_t size)
{
    if (!hex || strlen(hex) != 2 * size)
        return 0;
    for (size_t i = 0; i < size; ++i) {
        int upper = nibble(hex[2 * i]), lower = nibble(hex[2 * i + 1]);
        if (upper < 0 || lower < 0)
            return 0;
        out[i] = (unsigned char)((upper << 4) | lower);
    }
    return 1;
}

static int verify(json_object *record, const char *password)
{
    if (!record || !password || !is_admin(record))
        return 0;
    size_t length = strnlen(password, MAX_PASSWORD + 1);
    int64_t iterations = integer(record, "iterations");
    const char *salt_hex = field(record, "saltHex");
    size_t salt_size = salt_hex ? strlen(salt_hex) / 2 : 0;
    if (length == 0 || length > MAX_PASSWORD || strpbrk(password, "\r\n") ||
        iterations < 100000 || iterations > UINT32_MAX || salt_size < 16)
        return 0;
    unsigned char actual[HASH_BYTES] = {0}, expected[HASH_BYTES] = {0};
    unsigned char *salt = malloc(salt_size);
    int match = salt && decode(salt_hex, salt, salt_size) &&
        decode(field(record, "passwordHashHex"), expected, sizeof(expected)) &&
        mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)password,
            length, salt, salt_size, (unsigned)iterations, sizeof(actual), actual) == 0 &&
        mbedtls_ct_memcmp(actual, expected, sizeof(actual)) == 0;
    mbedtls_platform_zeroize(actual, sizeof(actual));
    mbedtls_platform_zeroize(expected, sizeof(expected));
    free(salt);
    return match;
}

static int context_allowed(pam_handle_t *pamh)
{
    const void *service = NULL;
    const char *user = NULL;
    return geteuid() == 0 && pam_get_item(pamh, PAM_SERVICE, &service) == PAM_SUCCESS &&
           same(service, "elysium-ssh") && pam_get_user(pamh, &user, "Login:") == PAM_SUCCESS &&
           same(user, "root");
}

static int policy_enabled(int directory)
{
    json_object *p = read_record(directory, "access-policy.json");
    int enabled = p && json_object_object_length(p) == 2 && integer(p, "schemaVersion") == 1 &&
                  same(field(p, "ssh"), "webPassword");
    json_object_put(p);
    return enabled;
}

static int device_directory(void)
{
    int etc = trusted_directory(AT_FDCWD, "/etc");
    if (etc < 0)
        return -1;
    int result = trusted_directory(etc, "elysium");
    close(etc);
    return result;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags; (void)argc; (void)argv;
    if (!context_allowed(pamh))
        return PAM_AUTH_ERR;
    int device = device_directory();
    if (device < 0)
        return PAM_AUTH_ERR;
    int auth = policy_enabled(device) ? trusted_directory(device, "auth") : -1;
    close(device);
    if (auth < 0)
        return PAM_AUTH_ERR;
    json_object *record = read_record(auth, "admin.json");
    close(auth);
    const char *password = NULL;
    int accepted = record &&
        pam_get_authtok(pamh, PAM_AUTHTOK, &password, "Password:") == PAM_SUCCESS &&
        verify(record, password);
    json_object_put(record);
    return accepted ? PAM_SUCCESS : PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags; (void)argc; (void)argv;
    if (!context_allowed(pamh))
        return PAM_PERM_DENIED;
    int device = device_directory();
    if (device < 0)
        return PAM_PERM_DENIED;
    int allowed = policy_enabled(device);
    close(device);
    return allowed ? PAM_SUCCESS : PAM_PERM_DENIED;
}
