/* FreeBSD: _POSIX_C_SOURCE hides __BSD_VISIBLE (explicit_bzero);
 * leave feature macros unset there (see src/lock/lock.c). */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

/*
 * App-password backend (DESIGN Sec. 11.1): Argon2id PHC hashes in
 * per-user store files, mode 0600, lines:
 *
 *   id <TAB> label <TAB> $argon2id$v=19$m=...,t=...,p=...$salt$hash <TAB> created <TAB> last_used
 *
 * The KDF parameters are embedded in the PHC string by libargon2,
 * so raising them later only affects newly issued credentials.
 */

#include "alldav/auth.h"
#include "alldav/util.h"

#include <argon2.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* libargon2 encoded length bound for our parameters. */
#define ENC_LEN 128
/* Dummy hash verified for unknown users so timing does not reveal
 * whether a user has any credentials. Generated once at first use
 * from a fixed throwaway password; the salt is random per process
 * via argon2's own hashing of a constant (the verify cost matches
 * a real entry because parameters are identical). */
static char g_dummy_hash[ENC_LEN];
static pthread_once_t g_dummy_once = PTHREAD_ONCE_INIT;

#define T_COST 3
#define M_COST_KIB (64 * 1024)
#define PARALLELISM 4
#define SALT_LEN 16
#define TAG_LEN 32

static bool valid_user(const char *user) {
    if (!user || !user[0])
        return false;
    size_t n = strlen(user);
    if (n > 128)
        return false;
    return ad_segment_valid(user, n);
}

static bool valid_label(const char *label) {
    if (!label || !label[0] || strlen(label) > 128)
        return false;
    for (const char *p = label; *p; p++)
        if (*p == '\t' || *p == '\n' || *p == '\r')
            return false;
    return ad_utf8_valid(label, strlen(label));
}

static char *user_path(const char *store_dir, const char *user) {
    size_t need = strlen(store_dir) + 1 + strlen(user) + 14; /* ".app_password" + NUL */
    char *p = malloc(need);
    if (!p)
        return NULL;
    snprintf(p, need, "%s/%s.app_password", store_dir, user);
    return p;
}

static int ensure_dir(const char *dir) {
    struct stat st;
    if (stat(dir, &st) == 0)
        return S_ISDIR(st.st_mode) ? 0 : -1;
    /* create parents one level at a time (store_dir may nest) */
    char buf[1024];
    if (strlen(dir) >= sizeof(buf))
        return -1;
    strcpy(buf, dir);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0700) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST ? 0 : -1;
}

static void rand_bytes(unsigned char *out, size_t n) {
    /* caller checks failures via the URLError-free path: use
     * getrandom via /dev/urandom; abort-free fallback fills from
     * time+pid only if the device is unavailable (should not happen
     * on supported platforms). */
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        uint64_t x = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
        for (size_t i = 0; i < n; i++) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
            out[i] = (unsigned char)(x >> 56);
        }
        return;
    }
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, out + off, n - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        off += (size_t)r;
    }
    close(fd);
    if (off < n)
        memset(out + off, 0, n - off);
}

ad_auth_err_t ad_app_password_generate(char *out, size_t outcap) {
    if (!out || outcap < 44)
        return AD_AUTH_ERR_INVALID;
    unsigned char raw[32];
    rand_bytes(raw, sizeof(raw));
    static const char *hexd = "0123456789abcdef";
    /* base64url without padding, 32 bytes -> 43 chars */
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i + 3 <= sizeof(raw); i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1] << 8) | raw[i + 2];
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        out[o++] = b64[(v >> 6) & 63];
        out[o++] = b64[v & 63];
    }
    /* 32 = 30 + 2: last group encodes 2 bytes -> 3 chars */
    uint32_t v = ((uint32_t)raw[30] << 16) | ((uint32_t)raw[31] << 8);
    out[o++] = b64[(v >> 18) & 63];
    out[o++] = b64[(v >> 12) & 63];
    out[o++] = b64[(v >> 6) & 63];
    out[o] = '\0';
    (void)hexd;
    return AD_AUTH_OK;
}

ad_auth_err_t ad_app_password_hash(const char *password, char *out, size_t outcap) {
    if (!password || !out || outcap < ENC_LEN)
        return AD_AUTH_ERR_INVALID;
    unsigned char salt[SALT_LEN];
    rand_bytes(salt, sizeof(salt));
    int rc = argon2id_hash_encoded(T_COST, M_COST_KIB, PARALLELISM, password, strlen(password),
                                   salt, SALT_LEN, TAG_LEN, out, outcap);
    explicit_bzero(salt, sizeof(salt));
    return rc == ARGON2_OK ? AD_AUTH_OK : AD_AUTH_ERR_INVALID;
}

bool ad_app_password_verify(const char *encoded, const char *password) {
    if (!encoded || !password)
        return false;
    return argon2id_verify(encoded, password, strlen(password)) == ARGON2_OK;
}

/* ---------------- store file ---------------- */

typedef struct {
    char *id;
    char *label;
    char *hash;
    long created;
    long last_used;
} entry_t;

static void entries_free(entry_t *e, size_t n) {
    if (!e)
        return;
    for (size_t i = 0; i < n; i++) {
        free(e[i].id);
        free(e[i].label);
        free(e[i].hash);
    }
    free(e);
}

/* Returns 0 ok (n may be 0), 1 absent file, -1 io/nomem. */
static int load_entries(const char *path, entry_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    entry_t *arr = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    while ((llen = getline(&line, &lcap, f)) >= 0) {
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r'))
            line[--llen] = '\0';
        if (line[0] == '\0')
            continue;
        /* id \t label \t hash \t created \t last_used */
        char *t1 = strchr(line, '\t');
        if (!t1)
            continue;
        char *t2 = strchr(t1 + 1, '\t');
        if (!t2)
            continue;
        char *t3 = strchr(t2 + 1, '\t');
        if (!t3)
            continue;
        char *t4 = strchr(t3 + 1, '\t');
        *t1 = *t2 = *t3 = '\0';
        long created = t4 ? strtol(t3 + 1, NULL, 10) : 0;
        long last = t4 ? strtol(t4 + 1, NULL, 10) : 0;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            entry_t *na = realloc(arr, nc * sizeof(*na));
            if (!na) {
                free(line);
                fclose(f);
                entries_free(arr, n);
                return -1;
            }
            arr = na;
            cap = nc;
        }
        arr[n].id = ad_xstrdup(line);
        arr[n].label = ad_xstrdup(t1 + 1);
        arr[n].hash = ad_xstrdup(t2 + 1);
        arr[n].created = created;
        arr[n].last_used = last;
        if (!arr[n].id || !arr[n].label || !arr[n].hash) {
            free(arr[n].id);
            free(arr[n].label);
            free(arr[n].hash);
            free(line);
            fclose(f);
            entries_free(arr, n);
            return -1;
        }
        n++;
    }
    free(line);
    fclose(f);
    *out = arr;
    *nout = n;
    return 0;
}

static int save_entries(const char *path, const entry_t *e, size_t n) {
    /* atomic rewrite via temp file in the same directory, 0600;
     * preserve the previous owner's uid/gid across the rename so
     * a root-run admin rewrite cannot lock the daemon out of its
     * own credential store */
    ad_file_owner_t keep;
    ad_file_owner_capture(path, &keep);
    char tmp[1024];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid()) >= (int)sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (fprintf(f, "%s\t%s\t%s\t%ld\t%ld\n", e[i].id, e[i].label, e[i].hash, e[i].created,
                    e[i].last_used) < 0) {
            fclose(f);
            unlink(tmp);
            return -1;
        }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    if (fclose(f) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    /* ensure final mode is exactly 0600 regardless of umask history */
    (void)chmod(path, 0600);
    ad_file_owner_restore(path, &keep);
    return 0;
}

void ad_app_password_entries_free(ad_app_password_entry_t *entries, size_t n) {
    if (!entries)
        return;
    for (size_t i = 0; i < n; i++) {
        free(entries[i].id);
        free(entries[i].label);
    }
    free(entries);
}

ad_auth_err_t ad_app_password_add(const char *store_dir, const char *user, const char *label,
                                  const char *password, char **id_out) {
    if (!store_dir || !password || !id_out || !valid_user(user) || !valid_label(label))
        return AD_AUTH_ERR_INVALID;
    *id_out = NULL;
    if (ensure_dir(store_dir) != 0)
        return AD_AUTH_ERR_IO;
    char *path = user_path(store_dir, user);
    if (!path)
        return AD_AUTH_ERR_NOMEM;
    entry_t *arr = NULL;
    size_t n = 0;
    int lr = load_entries(path, &arr, &n);
    if (lr < 0) {
        free(path);
        return AD_AUTH_ERR_IO;
    }
    char hash[ENC_LEN];
    ad_auth_err_t he = ad_app_password_hash(password, hash, sizeof(hash));
    if (he != AD_AUTH_OK) {
        entries_free(arr, n);
        free(path);
        return he;
    }
    for (int attempt = 0; attempt < 4; attempt++) {
        unsigned char idb[8];
        rand_bytes(idb, sizeof(idb));
        char id[17];
        static const char *hexd = "0123456789abcdef";
        for (int i = 0; i < 8; i++) {
            id[(size_t)i * 2] = hexd[(idb[i] >> 4) & 15];
            id[i * 2 + 1] = hexd[idb[i] & 15];
        }
        id[16] = '\0';
        bool clash = false;
        for (size_t i = 0; i < n; i++)
            if (strcmp(arr[i].id, id) == 0)
                clash = true;
        if (clash)
            continue;
        entry_t *na = realloc(arr, (n + 1) * sizeof(*na));
        if (!na) {
            entries_free(arr, n);
            free(path);
            return AD_AUTH_ERR_NOMEM;
        }
        arr = na;
        arr[n].id = ad_xstrdup(id);
        arr[n].label = ad_xstrdup(label);
        arr[n].hash = ad_xstrdup(hash);
        arr[n].created = (long)time(NULL);
        arr[n].last_used = 0;
        if (!arr[n].id || !arr[n].label || !arr[n].hash) {
            free(arr[n].id);
            free(arr[n].label);
            free(arr[n].hash);
            entries_free(arr, n);
            free(path);
            return AD_AUTH_ERR_NOMEM;
        }
        n++;
        if (save_entries(path, arr, n) != 0) {
            entries_free(arr, n);
            free(path);
            return AD_AUTH_ERR_IO;
        }
        *id_out = ad_xstrdup(id);
        entries_free(arr, n);
        free(path);
        return *id_out ? AD_AUTH_OK : AD_AUTH_ERR_NOMEM;
    }
    entries_free(arr, n);
    free(path);
    return AD_AUTH_ERR_EXISTS;
}

ad_auth_err_t ad_app_password_revoke(const char *store_dir, const char *user, const char *id) {
    if (!store_dir || !id || !valid_user(user))
        return AD_AUTH_ERR_INVALID;
    char *path = user_path(store_dir, user);
    if (!path)
        return AD_AUTH_ERR_NOMEM;
    entry_t *arr = NULL;
    size_t n = 0;
    int lr = load_entries(path, &arr, &n);
    if (lr == 1) {
        free(path);
        return AD_AUTH_ERR_NOTFOUND;
    }
    if (lr < 0) {
        free(path);
        return AD_AUTH_ERR_IO;
    }
    size_t found = n;
    for (size_t i = 0; i < n; i++)
        if (strcmp(arr[i].id, id) == 0)
            found = i;
    if (found == n) {
        entries_free(arr, n);
        free(path);
        return AD_AUTH_ERR_NOTFOUND;
    }
    free(arr[found].id);
    free(arr[found].label);
    free(arr[found].hash);
    memmove(&arr[found], &arr[found + 1], (n - found - 1) * sizeof(*arr));
    n--;
    int sr = save_entries(path, arr, n);
    entries_free(arr, n);
    free(path);
    return sr == 0 ? AD_AUTH_OK : AD_AUTH_ERR_IO;
}

ad_auth_err_t ad_app_password_list(const char *store_dir, const char *user,
                                   ad_app_password_entry_t **out, size_t *nout) {
    if (!store_dir || !out || !nout || !valid_user(user))
        return AD_AUTH_ERR_INVALID;
    *out = NULL;
    *nout = 0;
    char *path = user_path(store_dir, user);
    if (!path)
        return AD_AUTH_ERR_NOMEM;
    entry_t *arr = NULL;
    size_t n = 0;
    int lr = load_entries(path, &arr, &n);
    free(path);
    if (lr == 1)
        return AD_AUTH_OK; /* no credentials yet */
    if (lr < 0)
        return AD_AUTH_ERR_IO;
    ad_app_password_entry_t *pub = calloc(n ? n : 1, sizeof(*pub));
    if (!pub) {
        entries_free(arr, n);
        return AD_AUTH_ERR_NOMEM;
    }
    for (size_t i = 0; i < n; i++) {
        pub[i].id = ad_xstrdup(arr[i].id);
        pub[i].label = ad_xstrdup(arr[i].label);
        pub[i].created = arr[i].created;
        pub[i].last_used = arr[i].last_used;
        if (!pub[i].id || !pub[i].label) {
            ad_app_password_entries_free(pub, n);
            entries_free(arr, n);
            return AD_AUTH_ERR_NOMEM;
        }
    }
    entries_free(arr, n);
    *out = pub;
    *nout = n;
    return AD_AUTH_OK;
}

static void init_dummy(void) {
    unsigned char salt[SALT_LEN];
    rand_bytes(salt, sizeof(salt));
    (void)argon2id_hash_encoded(T_COST, M_COST_KIB, PARALLELISM, "alldav-dummy-credential", 23,
                                salt, SALT_LEN, TAG_LEN, g_dummy_hash, sizeof(g_dummy_hash));
    explicit_bzero(salt, sizeof(salt));
}

static void ensure_dummy(void) {
    /* Thread-safe lazy init: worker threads verify concurrently. */
    (void)pthread_once(&g_dummy_once, init_dummy);
}

ad_auth_err_t ad_app_password_verify_user(const char *store_dir, const char *user,
                                          const char *password) {
    if (!store_dir || !password || !valid_user(user))
        return AD_AUTH_ERR_INVALID;
    char *path = user_path(store_dir, user);
    if (!path)
        return AD_AUTH_ERR_NOMEM;
    entry_t *arr = NULL;
    size_t n = 0;
    int lr = load_entries(path, &arr, &n);
    if (lr != 0) {
        /* absent or unreadable store: still pay one KDF */
        ensure_dummy();
        (void)ad_app_password_verify(g_dummy_hash, password);
        free(path);
        return lr == 1 ? AD_AUTH_ERR_NOTFOUND : AD_AUTH_ERR_IO;
    }
    ad_auth_err_t result = AD_AUTH_ERR_NOTFOUND;
    bool used_dirty = false;
    for (size_t i = 0; i < n; i++) {
        if (ad_app_password_verify(arr[i].hash, password)) {
            result = AD_AUTH_OK;
            /* Persist last_used at most hourly: DAV clients
             * authenticate on every request, and rewriting the
             * store file (temp + fsync + rename) per success
             * dominated request latency and contended between
             * job workers. A crashed update only loses the
             * timestamp, never the credential. */
            long now = (long)time(NULL);
            if (now - arr[i].last_used >= 3600) {
                arr[i].last_used = now;
                used_dirty = true;
            }
            break;
        }
    }
    if (result == AD_AUTH_OK && used_dirty) {
        if (save_entries(path, arr, n) != 0)
            result = AD_AUTH_ERR_IO;
    } else if (result != AD_AUTH_OK && n == 0) {
        ensure_dummy();
        (void)ad_app_password_verify(g_dummy_hash, password);
    }
    entries_free(arr, n);
    free(path);
    return result;
}
