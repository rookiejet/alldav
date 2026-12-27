#define _GNU_SOURCE 1
#define _DEFAULT_SOURCE 1
#include "../core/internal.h"
#include "alldav/dav.h"
#include "alldav/lock.h"
#include "alldav/vdir.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
#include <sys/syscall.h>
#endif
#ifdef ALLDAV_HAVE_FICLONE
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif

/*
 * Filesystem store (libdavfs) + vdir-backed adapter.
 *
 * Security: every store path is walked component-by-component with
 * openat(O_NOFOLLOW) relative to the store root fd. Symlinks named by a
 * request can never escape. Managed dotfiles (leading '.') are rejected
 * before touching the filesystem.
 *
 * Metadata note: fs-backed resources use a strong etag derived from
 * identity fields (dev, ino, size, mtime); vdir members use the
 * content SHA-256 etag from libvdir so PROPFIND, GET and
 * sync-collection all agree (fill_meta hashes vdir member files).
 */

typedef struct {
    char *root; /* absolute, no trailing slash */
    int root_fd;
    bool is_vdir;
    /* Plain-fs deployments only (set via dav_store_set_sched_virtual
       by the daemon entry points): the RFC 6638 scheduling
       collections /inbox and /outbox are virtual - presented at the
       store root but backed under .alldav.d/scheduling/, so they
       can never collide with (or shadow) user folders of the same
       name in the files tree. Off for vdir stores (their root is
       already a private principal home), combined-store fs
       delegates, and Nextcloud substores. */
    bool sched_virtual;
    /* Per-user fs delegate (dav_fs_multi): whole store is one
     * principal's private tree. Drives the single_owner quota
     * op only; uid stays NULL so core owner_id synthesis,
     * displaynames and scheduling delivery are untouched. */
    bool single_owner;
    /* Per-user fs delegate: plain files tree for CalDAV
     * discovery purposes (no principal synthesis at "/"). */
    bool files_only;
    char *uid; /* vdir only */
    ad_vdir_t *vdir;
    /* vdir only: backend root (parent of collection-root/) for
       sibling-store resolution, plus the opened-sibling cache
       (borrowed refs handed to core for cross-principal
       scheduling delivery; owned here, closed in fs_close). */
    char *vdir_root;
    dav_store_t **siblings;
    size_t nsiblings;
    pthread_mutex_t siblings_mu;
    /* ETag memo: etag_for_stat is a pure function of the stat
     * tuple (dev, ino, size, mtime sec+nsec), so a direct-mapped
     * cache keyed by that tuple can never return a wrong etag -
     * worst case it returns the string hashing would produce.
     * Listings re-stat the same unchanged files on every sync;
     * this turns their per-entry SHA-256 into a probe + strdup.
     * Fixed-size table, overwrite eviction, freed at close. */
    pthread_mutex_t etag_mu;
    struct {
        uint64_t dev;
        uint64_t ino;
        uint64_t size;
        int64_t mtime_sec;
        int64_t mtime_nsec;
        char *etag; /* quoted form, owned by the slot */
        bool used;
    } etag_cache[1024];
} fs_impl_t;

static int mkdir_p_global(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* Split a normalised store path. On success segs_out/copy_out owned by
 * caller (free_split). Returns segment count, -1 invalid, -2 nomem.
 * The first nskip segments skip ad_segment_valid (used for the
 * internally injected .alldav.d/scheduling prefix segments, which
 * are dot-prefixed and would otherwise be rejected). */
static int split_pathn(const char *path, char ***segs_out, char **copy_out, int nskip) {
    *segs_out = NULL;
    *copy_out = NULL;
    if (!path || path[0] != '/')
        return -1;
    if (strcmp(path, "/") == 0)
        return 0;
    char *copy = strdup(path);
    if (!copy)
        return -2;
    size_t cap = 16, n = 0;
    char **segs = malloc(cap * sizeof(char *));
    if (!segs) {
        free(copy);
        return -2;
    }
    char *p = copy + 1;
    while (*p) {
        char *slash = strchr(p, '/');
        if (slash)
            *slash = '\0';
        size_t len = strlen(p);
        if (len == 0) {
            /* trailing slash or duplicate slash: skip empty segment */
            if (!slash)
                break;
            p = slash + 1;
            continue;
        }
        if ((int)n >= nskip && !ad_segment_valid(p, len)) {
            free(segs);
            free(copy);
            return -1;
        }
        if (n == cap) {
            cap *= 2;
            char **ns = realloc(segs, cap * sizeof(char *));
            if (!ns) {
                free(segs);
                free(copy);
                return -2;
            }
            segs = ns;
        }
        segs[n++] = p;
        if (!slash)
            break;
        p = slash + 1;
    }
    *segs_out = segs;
    *copy_out = copy;
    return (int)n;
}

static void free_split(char **segs, char *copy) {
    free(segs);
    free(copy);
}

/* Scheduling collection names reserved at the plain-fs store root
 * (see sched_virtual in fs_impl_t). */
static bool sched_coll_name(const char *seg, size_t len) {
    return (len == 5 && memcmp(seg, "inbox", 5) == 0) ||
           (len == 6 && memcmp(seg, "outbox", 6) == 0);
}

/* True when path names a scheduling collection itself ("/inbox" or
 * "/outbox", trailing slashes tolerated), as opposed to a member
 * below one. */
static bool sched_reserved_path(const char *path) {
    if (!path || path[0] != '/')
        return false;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/')
        len--;
    return sched_coll_name(path + 1, len - 1);
}

/* True when path is at or below a scheduling collection.
 * Caller guarantees path[0] == '/'. */
static bool sched_under_path(const char *path) {
    const char *seg = path + 1;
    size_t len = strcspn(seg, "/");
    return sched_coll_name(seg, len);
}

/* Split with the scheduling rewrite applied for plain-fs stores
 * with sched_virtual: "/inbox/..." resolves to segments
 * [.alldav.d, scheduling, inbox, ...] so every consumer (fd walks,
 * sidecar paths, recursive delete) lands in the hidden backing
 * tree. im may be NULL (vdir_depth on vdir stores): no rewrite. */
static int split_path(fs_impl_t *im, const char *path, char ***segs_out, char **copy_out) {
    if (im && im->sched_virtual && !im->is_vdir && path && path[0] == '/' &&
        sched_under_path(path)) {
        char rewritten[DAV_MAX_PATH + 32];
        int wn = snprintf(rewritten, sizeof(rewritten), "/.alldav.d/scheduling%s", path);
        if (wn < 0 || (size_t)wn >= sizeof(rewritten)) {
            *segs_out = NULL;
            *copy_out = NULL;
            return -2;
        }
        return split_pathn(rewritten, segs_out, copy_out, 2);
    }
    return split_pathn(path, segs_out, copy_out, 0);
}

/* Ensure the scheduling backing parent (.alldav.d/scheduling)
 * exists under the store root. Best-effort: the caller's mkdirat
 * surfaces any real failure. */
static void sched_ensure_parent(fs_impl_t *im) {
    int fd = openat(im->root_fd, ".alldav.d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (mkdirat(im->root_fd, ".alldav.d", 0755) != 0)
            return;
        fd = openat(im->root_fd, ".alldav.d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            return;
    }
    (void)mkdirat(fd, "scheduling", 0755);
    close(fd);
}

/* Parent dir fd for segs[0..n-1] via O_NOFOLLOW walk. n==0 -> dup(root).
 * Caller closes. Returns -1 with *err set. */
static int resolve_parent(fs_impl_t *im, char **segs, int n, dav_err_t *err) {
    int fd = dup(im->root_fd);
    if (fd < 0) {
        *err = DAV_ERR_IO;
        return -1;
    }
    for (int i = 0; i < n - 1; i++) {
        int nfd = openat(fd, segs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nfd < 0) {
            int e = errno;
            close(fd);
            *err = (e == ENOENT || e == ENOTDIR) ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
            return -1;
        }
        close(fd);
        fd = nfd;
    }
    return fd;
}

/* The target dir itself for reads/lists. Caller closes. */
static int resolve_dir(fs_impl_t *im, char **segs, int n, dav_err_t *err) {
    if (n == 0) {
        /* fresh open, not dup: dup shares the file offset with root_fd,
           so a previous fdopendir/readdir would leave the shared offset
           past entries the next listing must see */
        int fd = openat(im->root_fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            *err = DAV_ERR_IO;
        return fd;
    }
    int pfd = resolve_parent(im, segs, n, err);
    if (pfd < 0)
        return -1;
    int fd = openat(pfd, segs[n - 1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int e = errno;
    close(pfd);
    if (fd < 0) {
        *err = (e == ENOENT || e == ENOTDIR) ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
        return -1;
    }
    return fd;
}

static const char *content_type_for(const char *path) {
    const char *dot = strrchr(path, '.');
    const char *slash = strrchr(path, '/');
    if (!dot || (slash && dot < slash))
        return "application/octet-stream";
    const char *ext = dot + 1;
    if (!strcasecmp(ext, "txt"))
        return "text/plain";
    if (!strcasecmp(ext, "html") || !strcasecmp(ext, "htm"))
        return "text/html";
    if (!strcasecmp(ext, "xml"))
        return "application/xml";
    if (!strcasecmp(ext, "json"))
        return "application/json";
    if (!strcasecmp(ext, "ics"))
        return "text/calendar";
    if (!strcasecmp(ext, "vcf"))
        return "text/vcard";
    if (!strcasecmp(ext, "png"))
        return "image/png";
    if (!strcasecmp(ext, "jpg") || !strcasecmp(ext, "jpeg"))
        return "image/jpeg";
    if (!strcasecmp(ext, "gif"))
        return "image/gif";
    if (!strcasecmp(ext, "pdf"))
        return "application/pdf";
    if (!strcasecmp(ext, "zip"))
        return "application/zip";
    if (!strcasecmp(ext, "md"))
        return "text/markdown";
    if (!strcasecmp(ext, "css"))
        return "text/css";
    if (!strcasecmp(ext, "js"))
        return "application/javascript";
    /* media types: clients filter SEARCH/PROPFIND on these
     * prefixes (image/%, video/%), so the guessed type must be
     * right for the extensions cameras and phones produce */
    if (!strcasecmp(ext, "webp"))
        return "image/webp";
    if (!strcasecmp(ext, "bmp"))
        return "image/bmp";
    if (!strcasecmp(ext, "tif") || !strcasecmp(ext, "tiff"))
        return "image/tiff";
    if (!strcasecmp(ext, "heic"))
        return "image/heic";
    if (!strcasecmp(ext, "heif"))
        return "image/heif";
    if (!strcasecmp(ext, "svg"))
        return "image/svg+xml";
    if (!strcasecmp(ext, "mp4") || !strcasecmp(ext, "m4v"))
        return "video/mp4";
    if (!strcasecmp(ext, "mov"))
        return "video/quicktime";
    if (!strcasecmp(ext, "webm"))
        return "video/webm";
    if (!strcasecmp(ext, "mkv"))
        return "video/x-matroska";
    if (!strcasecmp(ext, "avi"))
        return "video/x-msvideo";
    if (!strcasecmp(ext, "mp3"))
        return "audio/mpeg";
    if (!strcasecmp(ext, "wav"))
        return "audio/x-wav";
    if (!strcasecmp(ext, "m4a"))
        return "audio/mp4";
    if (!strcasecmp(ext, "ogg"))
        return "audio/ogg";
    if (!strcasecmp(ext, "flac"))
        return "audio/flac";
    return "application/octet-stream";
}

/* Birth time (epoch ns, 0 = unknown) for an already-stat'ed
 * struct stat, by whichever channel the platform offers:
 * BSD/macOS st_birthtim, Linux statx btime (needs a path or fd,
 * hence the variants below). fs.c keeps every fill site on the
 * struct-stat shape, so the Linux path re-stats once. */
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) ||   \
    defined(__DragonFly__)
static int64_t ctime_from_stat(const struct stat *st) {
    return (int64_t)st->st_birthtim.tv_sec * 1000000000LL + st->st_birthtim.tv_nsec;
}
#elif defined(__linux__) && !defined(ALLDAV_NO_STATX)
/* statx via the raw syscall: works on glibc and musl alike, and
 * static linking never drags in a wrapper. STATX_BTIME is bit
 * 0x800 of the result mask; filesystems without birth time
 * (some overlay/tmpfs setups) simply never set it. */
struct alldav_statx_timestamp {
    int64_t tv_sec;
    uint32_t tv_nsec;
    int32_t __reserved;
};
struct alldav_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct alldav_statx_timestamp stx_atime;
    struct alldav_statx_timestamp stx_btime;
    struct alldav_statx_timestamp stx_ctime;
    struct alldav_statx_timestamp stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
};
#define ALLDAV_STATX_BTIME 0x00000800u

static int64_t ctime_from_statx(int dirfd, const char *name, bool follow) {
    struct alldav_statx stx;
    long rc =
        syscall(SYS_statx, dirfd, name, follow ? 0 : AT_SYMLINK_NOFOLLOW, ALLDAV_STATX_BTIME, &stx);
    if (rc != 0 || !(stx.stx_mask & ALLDAV_STATX_BTIME))
        return 0;
    return stx.stx_btime.tv_sec * 1000000000LL + (int64_t)stx.stx_btime.tv_nsec;
}

/* Linux call sites hold an fd/path and use ctime_from_statx
 * directly; this shape exists so the non-Linux branches below
 * compile identically. Kept referenced to stay -Werror clean. */
static int64_t ctime_from_stat(const struct stat *st) {
    (void)st;
    return 0;
}
__attribute__((used)) static int64_t alldav_ctime_from_stat_ref(const struct stat *st) {
    return ctime_from_stat(st);
}
#else
static int64_t ctime_from_stat(const struct stat *st) {
    (void)st;
    return 0;
}
#endif

static char *etag_compute(const struct stat *st) {
    char hex[65];
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%llu-%llu-%llu-%llu", (unsigned long long)st->st_dev,
             (unsigned long long)st->st_ino, (unsigned long long)st->st_size,
             (unsigned long long)st->st_mtim.tv_nsec ^
                 ((unsigned long long)st->st_mtim.tv_sec << 20));
    ad_sha256_hex(tmp, strlen(tmp), hex);
    char *r = malloc(67);
    if (!r)
        return NULL;
    r[0] = '"';
    memcpy(r + 1, hex, 64);
    r[65] = '"';
    r[66] = '\0';
    return r;
}

/* ETag for a stat tuple, memoised per impl (see etag_cache in
 * fs_impl_t). Returns a fresh allocation on every call. */
static char *etag_for_stat(fs_impl_t *im, const struct stat *st) {
    uint64_t dev = (uint64_t)st->st_dev;
    uint64_t ino = (uint64_t)st->st_ino;
    uint64_t size = (uint64_t)st->st_size;
    int64_t msec = (int64_t)st->st_mtim.tv_sec;
    int64_t mnsec = (int64_t)st->st_mtim.tv_nsec;
    uint64_t mix = dev * 0x9e3779b97f4a7c15ULL ^ ino * 0xc2b2ae3d27d4eb4fULL ^
                   (uint64_t)msec * 0x165667919e3779f9ULL;
    size_t slot = (size_t)(mix & 1023u);
    pthread_mutex_lock(&im->etag_mu);
    if (im->etag_cache[slot].used && im->etag_cache[slot].etag && im->etag_cache[slot].dev == dev &&
        im->etag_cache[slot].ino == ino && im->etag_cache[slot].size == size &&
        im->etag_cache[slot].mtime_sec == msec && im->etag_cache[slot].mtime_nsec == mnsec) {
        char *hit = strdup(im->etag_cache[slot].etag);
        pthread_mutex_unlock(&im->etag_mu);
        return hit;
    }
    pthread_mutex_unlock(&im->etag_mu);
    char *fresh = etag_compute(st);
    if (!fresh)
        return NULL;
    /* insert only on successful copy: a failed strdup leaves any
     * previous occupant intact (never a used slot with NULL etag) */
    char *copy = strdup(fresh);
    if (copy) {
        pthread_mutex_lock(&im->etag_mu);
        free(im->etag_cache[slot].etag);
        im->etag_cache[slot].etag = copy;
        im->etag_cache[slot].dev = dev;
        im->etag_cache[slot].ino = ino;
        im->etag_cache[slot].size = size;
        im->etag_cache[slot].mtime_sec = msec;
        im->etag_cache[slot].mtime_nsec = mnsec;
        im->etag_cache[slot].used = true;
        pthread_mutex_unlock(&im->etag_mu);
    }
    return fresh;
}

static dav_err_t fill_meta(fs_impl_t *im, const char *path, dav_meta_t *out) {
    dav_meta_init(out);
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n < 0) {
        free_split(segs, copy);
        return n == -2 ? DAV_ERR_NOMEM : DAV_ERR_INVALID;
    }
    out->path = strdup(path);
    if (!out->path) {
        free_split(segs, copy);
        return DAV_ERR_NOMEM;
    }
    if (n == 0) {
        struct stat st;
        if (fstat(im->root_fd, &st) != 0) {
            free_split(segs, copy);
            return DAV_ERR_IO;
        }
        out->kind = DAV_RES_COLLECTION;
        out->size = 0;
        out->mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
        out->ctime_ns = ctime_from_statx(im->root_fd, "", false);
#else
        out->ctime_ns = ctime_from_stat(&st);
#endif
        out->etag = etag_for_stat(im, &st);
        out->content_type = strdup("");
        free_split(segs, copy);
        return DAV_OK;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    struct stat st;
    int rc = fstatat(pfd, segs[n - 1], &st, AT_SYMLINK_NOFOLLOW);
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
    int64_t ctime_ns = rc == 0 ? ctime_from_statx(pfd, segs[n - 1], false) : 0;
#endif
    close(pfd);
    if (rc != 0) {
        int e = errno;
        free_split(segs, copy);
        return (e == ENOENT || e == ENOTDIR) ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
    }
    if (S_ISLNK(st.st_mode)) {
        free_split(segs, copy);
        return DAV_ERR_FORBIDDEN;
    }
    out->kind = S_ISDIR(st.st_mode) ? DAV_RES_COLLECTION : DAV_RES_FILE;
    out->size = (uint64_t)st.st_size;
    out->mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
    out->ctime_ns = ctime_ns;
#else
    out->ctime_ns = ctime_from_stat(&st);
#endif
    out->etag = NULL;
    if (im->is_vdir && out->kind == DAV_RES_FILE && n == 2) {
        /* vdir member: content-hash etag (matches libvdir/sync). Files
           over the cap keep the identity etag rather than hashing
           unbounded foreign content on every stat. */
        if (st.st_size <= (off_t)(64 * 1024 * 1024)) {
            dav_err_t perr = DAV_OK;
            int pfd2 = resolve_parent(im, segs, n, &perr);
            int mfd = pfd2 >= 0 ? openat(pfd2, segs[n - 1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
            if (mfd < 0 && pfd2 >= 0)
                close(pfd2);
            if (mfd >= 0) {
                ad_sha256_ctx_t ctx;
                ad_sha256_init(&ctx);
                char buf[65536];
                ssize_t rr;
                bool bad = false;
                while ((rr = read(mfd, buf, sizeof(buf))) > 0)
                    ad_sha256_update(&ctx, (const unsigned char *)buf, (size_t)rr);
                if (rr < 0)
                    bad = true;
                close(mfd);
                close(pfd2);
                if (!bad) {
                    unsigned char digest[32];
                    char hex[65];
                    ad_sha256_final(&ctx, digest);
                    for (int i = 0; i < 32; i++)
                        snprintf(hex + (size_t)i * 2, 3, "%02x", digest[i]);
                    out->etag = malloc(67);
                    if (out->etag) {
                        out->etag[0] = '"';
                        memcpy(out->etag + 1, hex, 64);
                        out->etag[65] = '"';
                        out->etag[66] = '\0';
                    }
                }
            }
        }
    }
    if (!out->etag)
        out->etag = etag_for_stat(im, &st);
    out->content_type = strdup(out->kind == DAV_RES_FILE ? content_type_for(path) : "");
    free_split(segs, copy);
    if (!out->etag || !out->content_type)
        return DAV_ERR_NOMEM;
    return DAV_OK;
}

static dav_err_t fs_stat(dav_store_t *s, const char *path, dav_meta_t *out) {
    return fill_meta((fs_impl_t *)s->impl, path, out);
}

/* bsearch comparator for a char* key over char** elements: the
 * key pointer is the string itself, elements are char* slots. */
static int cmp_strkey(const void *a, const void *b) {
    return strcmp((const char *)a, *(const char *const *)b);
}

/* Dead-prop sidecar readers (defined with the sidecar block below;
 * fs_list's preload uses them). read_lines_at: 1 ENOENT, 0 ok,
 * -1 error/OOM. fs_props_parse_lines: 0 ok, -1 OOM (callers reset
 * out). */
static int read_lines_at(int dirfd, const char *name, char ***lines_out, size_t *n_out);
static int fs_props_parse_lines(char **lines, size_t n, dav_prop_list_t *out);

static dav_err_t fs_list(dav_store_t *s, const char *path, dav_meta_t **out, size_t *nout) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    *out = NULL;
    *nout = 0;
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n < 0) {
        free_split(segs, copy);
        return n == -2 ? DAV_ERR_NOMEM : DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int dfd = resolve_dir(im, segs, n, &err);
    free_split(segs, copy);
    if (dfd < 0)
        return err;
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        return DAV_ERR_IO;
    }
    /* Collect names first, then stat each entry relative to the
     * still-open directory fd. The previous implementation called
     * fill_meta() per child, which re-walked the path from the root
     * fd for every entry (openat chain + split + strdup per child);
     * on a 200-member Depth:1 PROPFIND that dominated the request
     * cost. The meta built here must stay byte-identical to
     * fill_meta(): same kind/size/mtime rules, same symlink skip,
     * same vdir member content-hash etags. */
    char **names = NULL;
    size_t nn = 0, ncap = 0;
    struct dirent *de;
    const bool sched_root = im->sched_virtual && !im->is_vdir && n == 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        /* Reserved names at the root: a real user folder called
           inbox/outbox is shadowed by the virtual scheduling
           collection (injected below when its backing exists). */
        if (sched_root && sched_coll_name(de->d_name, strlen(de->d_name)))
            continue;
        if (!ad_segment_valid(de->d_name, strlen(de->d_name)))
            continue;
        if (nn == ncap) {
            size_t nc = ncap ? ncap * 2 : 32;
            char **na = realloc(names, nc * sizeof(char *));
            if (!na) {
                closedir(d);
                for (size_t i = 0; i < nn; i++)
                    free(names[i]);
                free(names);
                return DAV_ERR_NOMEM;
            }
            names = na;
            ncap = nc;
        }
        names[nn++] = strdup(de->d_name);
    }
    int dir_fd = dirfd(d);
    dav_meta_t *arr = NULL;
    size_t cnt = 0, cap = 0;
    for (size_t i = 0; i < nn; i++) {
        struct stat st;
        if (dir_fd < 0 || fstatat(dir_fd, names[i], &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (S_ISLNK(st.st_mode))
            continue; /* fill_meta reports DAV_ERR_FORBIDDEN; listing skips */
        size_t need = strlen(path) + 1 + strlen(names[i]) + 2;
        char *cpath = malloc(need);
        if (!cpath)
            continue;
        {
            size_t pl = strlen(path);
            while (pl > 1 && path[pl - 1] == '/')
                pl--;
            if (pl == 1)
                snprintf(cpath, need, "/%s", names[i]);
            else
                snprintf(cpath, need, "%.*s/%s", (int)pl, path, names[i]);
        }
        dav_meta_t m;
        dav_meta_init(&m);
        m.path = cpath;
        m.kind = S_ISDIR(st.st_mode) ? DAV_RES_COLLECTION : DAV_RES_FILE;
        m.size = (uint64_t)st.st_size;
        m.mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
        m.ctime_ns = ctime_from_statx(dir_fd, names[i], false);
#else
        m.ctime_ns = ctime_from_stat(&st);
#endif
        m.etag = NULL;
        if (im->is_vdir && m.kind == DAV_RES_FILE && n == 1 &&
            st.st_size <= (off_t)(64 * 1024 * 1024)) {
            /* vdir member at child depth 2: content-hash etag, exactly
             * as fill_meta computes it (openat relative to dir_fd) */
            int mfd = openat(dir_fd, names[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (mfd >= 0) {
                ad_sha256_ctx_t ctx;
                ad_sha256_init(&ctx);
                char buf[65536];
                ssize_t rr;
                bool bad = false;
                while ((rr = read(mfd, buf, sizeof(buf))) > 0)
                    ad_sha256_update(&ctx, (const unsigned char *)buf, (size_t)rr);
                if (rr < 0)
                    bad = true;
                close(mfd);
                if (!bad) {
                    unsigned char digest[32];
                    char hex[65];
                    ad_sha256_final(&ctx, digest);
                    for (int k = 0; k < 32; k++)
                        snprintf(hex + (size_t)k * 2, 3, "%02x", digest[k]);
                    m.etag = malloc(67);
                    if (m.etag) {
                        m.etag[0] = '"';
                        memcpy(m.etag + 1, hex, 64);
                        m.etag[65] = '"';
                        m.etag[66] = '\0';
                    }
                }
            }
        }
        if (!m.etag)
            m.etag = etag_for_stat(im, &st);
        m.content_type = strdup(m.kind == DAV_RES_FILE ? content_type_for(cpath) : "");
        if (!m.etag || !m.content_type) {
            dav_meta_free(&m);
            closedir(d);
            for (size_t k = 0; k < cnt; k++)
                dav_meta_free(&arr[k]);
            free(arr);
            for (size_t k = 0; k < nn; k++)
                free(names[k]);
            free(names);
            return DAV_ERR_NOMEM;
        }
        if (cnt == cap) {
            size_t nc = cap ? cap * 2 : 32;
            dav_meta_t *na = realloc(arr, nc * sizeof(*na));
            if (!na) {
                dav_meta_free(&m);
                closedir(d);
                for (size_t k = 0; k < cnt; k++)
                    dav_meta_free(&arr[k]);
                free(arr);
                for (size_t k = 0; k < nn; k++)
                    free(names[k]);
                free(names);
                return DAV_ERR_NOMEM;
            }
            arr = na;
            cap = nc;
        }
        arr[cnt++] = m;
    }
    /* Dead-prop annotation + preload: the children's sidecars live
     * in the sibling .alldav.d directory as "<name>.props". One scan
     * of that directory annotates every meta (no_dead_props when no
     * sidecar exists) AND preloads the sidecars that do exist into
     * the metas (dead_props_loaded), so prop collection needs no
     * per-child open at all. Without the directory, none exist.
     * Any other failure (scan OOM, unreadable/torn sidecar) leaves
     * the affected metas unannotated/unloaded and collect falls
     * back to per-child props_get_all - the exact previous
     * behaviour. Runs before the sched injection below (injected
     * metas stay unannotated).
     * Equivalence: props_get_all answers empty iff the sidecar is
     * ENOENT (read_lines r==1) - exactly what absence from this
     * scan proves; a successfully read sidecar parses through the
     * same fs_props_parse_lines as fs_props_get_all. */
    if (dir_fd >= 0 && cnt > 0) {
        int adfd = openat(dir_fd, ".alldav.d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (adfd < 0 && errno == ENOENT) {
            for (size_t i = 0; i < cnt; i++)
                arr[i].no_dead_props = true;
        } else if (adfd >= 0) {
            char **pnames = NULL;
            size_t npn = 0, pcap = 0;
            bool oom = false;
            DIR *ad = fdopendir(adfd);
            int adfd_scan = dup(adfd);
            if (ad) {
                struct dirent *ae;
                while (!oom && (ae = readdir(ad)) != NULL) {
                    size_t nl = strlen(ae->d_name);
                    if (nl <= 6 || strcmp(ae->d_name + nl - 6, ".props") != 0)
                        continue;
                    if (npn == pcap) {
                        size_t nc2 = pcap ? pcap * 2 : 32;
                        char **na2 = realloc(pnames, nc2 * sizeof(char *));
                        if (!na2) {
                            oom = true;
                            break;
                        }
                        pnames = na2;
                        pcap = nc2;
                    }
                    pnames[npn] = strdup(ae->d_name);
                    if (!pnames[npn]) {
                        oom = true;
                        break;
                    }
                    npn++;
                }
                closedir(ad); /* closes adfd */
            } else {
                close(adfd);
                if (adfd_scan >= 0) {
                    close(adfd_scan);
                    adfd_scan = -1;
                }
            }
            if (!oom) {
                /* sort + binary search per child */
                for (size_t i = 1; i < npn; i++) {
                    char *tmp = pnames[i];
                    size_t j = i;
                    while (j > 0 && strcmp(pnames[j - 1], tmp) > 0) {
                        pnames[j] = pnames[j - 1];
                        j--;
                    }
                    pnames[j] = tmp;
                }
                for (size_t i = 0; i < cnt; i++) {
                    const char *bn = strrchr(arr[i].path, '/');
                    bn = bn ? bn + 1 : arr[i].path;
                    char want[280];
                    int wn = snprintf(want, sizeof(want), "%s.props", bn);
                    if (wn < 0 || (size_t)wn >= sizeof(want))
                        continue; /* cannot prove absence: leave unannotated */
                    bool found =
                        npn > 0 && bsearch(want, pnames, npn, sizeof(char *),
                                           (int (*)(const void *, const void *))cmp_strkey) != NULL;
                    if (!found) {
                        arr[i].no_dead_props = true;
                        continue;
                    }
                    /* sidecar exists: preload it (openat-relative to
                     * the .alldav.d handle, same parse as
                     * fs_props_get_all). Any failure leaves the
                     * meta unloaded for the collect fallback. */
                    if (adfd_scan < 0)
                        continue;
                    char **lines = NULL;
                    size_t nlines = 0;
                    if (read_lines_at(adfd_scan, want, &lines, &nlines) != 0)
                        continue;
                    dav_prop_list_t pl;
                    dav_props_init(&pl);
                    if (fs_props_parse_lines(lines, nlines, &pl) == 0) {
                        arr[i].dead_props = pl;
                        arr[i].dead_props_loaded = true;
                    } else {
                        dav_props_free(&pl);
                    }
                    for (size_t li = 0; li < nlines; li++)
                        free(lines[li]);
                    free(lines);
                }
            }
            for (size_t i = 0; i < npn; i++)
                free(pnames[i]);
            free(pnames);
            if (adfd_scan >= 0)
                close(adfd_scan);
        }
    }
    if (sched_root && dir_fd >= 0) {
        /* Inject the virtual scheduling collections whose backing
         * directories exist (created lazily at principal
         * discovery). Meta mirrors fill_meta for a collection. */
        static const char *const sched_names[] = {"inbox", "outbox"};
        for (size_t si = 0; si < 2; si++) {
            char rel[64];
            snprintf(rel, sizeof(rel), ".alldav.d/scheduling/%s", sched_names[si]);
            struct stat st;
            if (fstatat(dir_fd, rel, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode) ||
                S_ISLNK(st.st_mode))
                continue;
            dav_meta_t m;
            dav_meta_init(&m);
            size_t need = strlen(sched_names[si]) + 2;
            m.path = malloc(need);
            if (!m.path)
                continue;
            snprintf(m.path, need, "/%s", sched_names[si]);
            m.kind = DAV_RES_COLLECTION;
            m.size = 0;
            m.mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
            m.ctime_ns = ctime_from_statx(dir_fd, rel, false);
#else
            m.ctime_ns = ctime_from_stat(&st);
#endif
            m.etag = etag_for_stat(im, &st);
            m.content_type = strdup("");
            if (!m.etag || !m.content_type) {
                dav_meta_free(&m);
                continue;
            }
            if (cnt == cap) {
                size_t nc = cap ? cap * 2 : 32;
                dav_meta_t *na = realloc(arr, nc * sizeof(*na));
                if (!na) {
                    dav_meta_free(&m);
                    continue;
                }
                arr = na;
                cap = nc;
            }
            arr[cnt++] = m;
        }
    }
    closedir(d);
    for (size_t i = 0; i < nn; i++)
        free(names[i]);
    free(names);
    for (size_t i = 1; arr != NULL && i < cnt; i++) {
        dav_meta_t tmp = arr[i];
        size_t j = i;
        while (j > 0 && strcmp(arr[j - 1].path, tmp.path) > 0) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = tmp;
    }
    *out = arr;
    *nout = cnt;
    return DAV_OK;
}

/* Sizes-only subtree walk (tree_bytes op): fstatat recursion from
 * the resolved directory fd - no path strings, etags, sidecars or
 * sorts. Visibility rules mirror fs_list exactly (dot-entries and
 * symlinks skipped, invalid segments skipped, only regular files
 * counted) so quota numbers match the list-composed walk.
 * *budget decrements per entry seen; exhausting it fails the walk
 * (core then treats usage as unknown, as before). */
static dav_err_t fs_tree_walk(int dirfd, size_t *budget, uint64_t *used) {
    DIR *d = fdopendir(dup(dirfd));
    if (!d)
        return DAV_ERR_IO;
    dav_err_t err = DAV_OK;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        if (!ad_segment_valid(de->d_name, strlen(de->d_name)))
            continue;
        if (*budget == 0) {
            err = DAV_ERR_IO; /* over budget: usage unknown */
            break;
        }
        (*budget)--;
        struct stat st;
        if (fstatat(dirfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (S_ISLNK(st.st_mode))
            continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0)
                continue;
            err = fs_tree_walk(sub, budget, used);
            close(sub);
            if (err != DAV_OK)
                break;
        } else if (S_ISREG(st.st_mode)) {
            *used += (uint64_t)st.st_size;
        }
    }
    closedir(d);
    return err;
}

static dav_err_t fs_tree_bytes(dav_store_t *s, const char *path, size_t *budget,
                               uint64_t *used_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    *used_out = 0;
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n < 0) {
        free_split(segs, copy);
        return n == -2 ? DAV_ERR_NOMEM : DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int dfd = resolve_dir(im, segs, n, &err);
    free_split(segs, copy);
    if (dfd < 0)
        return err;
    *used_out = 0;
    err = fs_tree_walk(dfd, budget, used_out);
    close(dfd);
    return err;
}

static dav_err_t fs_read_all(dav_store_t *s, const char *path, ad_buf_t *out,
                             dav_meta_t *meta_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (meta_out) {
        dav_err_t r = fill_meta(im, path, meta_out);
        if (r != DAV_OK)
            return r;
        if (meta_out->kind == DAV_RES_COLLECTION)
            return DAV_ERR_INVALID;
    }
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    int fd = openat(pfd, segs[n - 1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(pfd);
    free_split(segs, copy);
    if (fd < 0)
        return errno == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return DAV_ERR_INVALID;
    }
    if (st.st_size > (off_t)(64 * 1024 * 1024)) {
        close(fd);
        return DAV_ERR_TOO_LARGE;
    }
    char chunk[16384];
    ssize_t r;
    while ((r = read(fd, chunk, sizeof(chunk))) > 0) {
        if (ad_buf_append(out, chunk, (size_t)r) != 0) {
            close(fd);
            return DAV_ERR_NOMEM;
        }
    }
    close(fd);
    return r < 0 ? DAV_ERR_IO : DAV_OK;
}

static int fs_open_read(dav_store_t *s, const char *path, int *fd_out, dav_meta_t *meta_out,
                        dav_err_t *err_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    *fd_out = -1;
    *err_out = DAV_OK;
    if (meta_out) {
        dav_err_t r = fill_meta(im, path, meta_out);
        if (r != DAV_OK) {
            *err_out = r;
            return -1;
        }
        if (meta_out->kind == DAV_RES_COLLECTION) {
            *err_out = DAV_ERR_INVALID;
            return -1;
        }
    }
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        *err_out = DAV_ERR_INVALID;
        return -1;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        *err_out = err;
        return -1;
    }
    int fd = openat(pfd, segs[n - 1], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(pfd);
    free_split(segs, copy);
    if (fd < 0) {
        *err_out = errno == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        *err_out = DAV_ERR_INVALID;
        return -1;
    }
    *fd_out = fd;
    return 0;
}

/* Shared tail of fs_write_new / fs_write_new_fd: the temp file
 * `fd` already holds the complete body; fsync, close, rename
 * onto the target, fsync the parent. Owns and closes fd in all
 * paths. `bad` reports a body-copy failure detected by the
 * caller before this point. */
static dav_err_t fs_write_finish(fs_impl_t *im, dav_store_t *s, const char *path, int pfd,
                                 const char *tmpname, int fd, int bad, char **segs, char *copy,
                                 int n, dav_meta_t *meta_out) {
    (void)im;
    if (fsync(fd) != 0) {
        /* best effort */
    }
    if (close(fd) != 0)
        bad = 1;
    if (bad) {
        unlinkat(pfd, tmpname, 0);
        close(pfd);
        free_split(segs, copy);
        return DAV_ERR_IO;
    }
    if (renameat(pfd, tmpname, pfd, segs[n - 1]) != 0) {
        unlinkat(pfd, tmpname, 0);
        close(pfd);
        free_split(segs, copy);
        return DAV_ERR_IO;
    }
    (void)fsync(pfd);
    close(pfd);
    free_split(segs, copy);
    /* search index maintenance (best-effort, advisory cache) */
    dav_search_index_path(s, path);
    if (meta_out)
        return fill_meta(im, path, meta_out);
    return DAV_OK;
}

/* Open the unique temp file for a write under parent fd `pfd`.
 * Returns fd >= 0 or -1. tmpname is filled on success.
 * Uniqueness: pid + process-wide atomic counter - pid alone
 * collides between concurrent worker threads (and writers in
 * other processes sharing the store), failing the O_EXCL create
 * intermittently. */
static int fs_write_tmp_open(int pfd, char *tmpname, size_t tmpcap) {
    static _Atomic uint64_t tmp_counter;
    snprintf(tmpname, tmpcap, ".alldav.tmp-%ld-%llu", (long)getpid(),
             (unsigned long long)atomic_fetch_add_explicit(&tmp_counter, 1, memory_order_relaxed));
    return openat(pfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
}

static dav_err_t fs_write_new(dav_store_t *s, const char *path, const char *data, size_t len,
                              dav_meta_t *meta_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    /* The virtual scheduling collections are server-managed:
       writing a resource onto the collection path itself is
       refused (members below it are fine). */
    if (im->sched_virtual && !im->is_vdir && sched_reserved_path(path))
        return DAV_ERR_FORBIDDEN;
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    char tmpname[256];
    int fd = fs_write_tmp_open(pfd, tmpname, sizeof(tmpname));
    if (fd < 0) {
        close(pfd);
        free_split(segs, copy);
        return DAV_ERR_IO;
    }
    size_t off = 0;
    int bad = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            bad = 1;
            break;
        }
        off += (size_t)w;
    }
    return fs_write_finish(im, s, path, pfd, tmpname, fd, bad, segs, copy, n, meta_out);
}

static dav_err_t fs_write_new_fd(dav_store_t *s, const char *path, int src_fd, uint64_t len,
                                 dav_meta_t *meta_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (im->sched_virtual && !im->is_vdir && sched_reserved_path(path))
        return DAV_ERR_FORBIDDEN;
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    if (lseek(src_fd, 0, SEEK_SET) < 0) {
        close(pfd);
        free_split(segs, copy);
        return DAV_ERR_IO;
    }
    char tmpname[256];
    int fd = fs_write_tmp_open(pfd, tmpname, sizeof(tmpname));
    if (fd < 0) {
        close(pfd);
        free_split(segs, copy);
        return DAV_ERR_IO;
    }
    char buf[65536];
    uint64_t off = 0;
    int bad = 0;
    while (off < len && !bad) {
        size_t want = len - off < sizeof(buf) ? (size_t)(len - off) : sizeof(buf);
        ssize_t r = read(src_fd, buf, want);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            bad = 1;
            break;
        }
        if (r == 0) {
            bad = 1; /* short spool */
            break;
        }
        size_t woff = 0;
        while (woff < (size_t)r) {
            ssize_t w = write(fd, buf + woff, (size_t)r - woff);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                bad = 1;
                break;
            }
            woff += (size_t)w;
        }
        off += (uint64_t)r;
    }
    /* Invariant: the source holds exactly the accounted length.
     * One probe byte past len: an over-long source means the
     * caller's accounting diverged from the bytes that arrived,
     * and storing the prefix would silently corrupt the resource.
     * (Short sources already fail in the loop above.) */
    if (!bad) {
        char probe;
        if (read(src_fd, &probe, 1) != 0)
            bad = 1;
    }
    return fs_write_finish(im, s, path, pfd, tmpname, fd, bad, segs, copy, n, meta_out);
}

static dav_err_t fs_mkcol(dav_store_t *s, const char *path) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    /* Creating a virtual scheduling collection must first create
       its hidden backing parent (.alldav.d/scheduling). */
    if (im->sched_virtual && !im->is_vdir && sched_reserved_path(path))
        sched_ensure_parent(im);
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    int rc = mkdirat(pfd, segs[n - 1], 0755);
    int e = errno;
    close(pfd);
    free_split(segs, copy);
    if (rc != 0)
        return e == EEXIST ? DAV_ERR_EXISTS : (e == ENOENT ? DAV_ERR_CONFLICT : DAV_ERR_IO);
    return DAV_OK;
}

/* Sidecar cleanup helpers (defined below with the props code):
   fs_remove uses them so a collection whose members carried dead
   props can be rmdir'd after the members are gone. */
static void sidecar_remove(fs_impl_t *im, const char *path);
static void collinfo_move(fs_impl_t *im, const char *src, const char *dst);
static int collinfo_copy(fs_impl_t *im, const char *src, const char *dst);
static void collinfo_remove(fs_impl_t *im, const char *path);
static int rm_tree_path(const char *dirpath, int depth);

static dav_err_t fs_remove(dav_store_t *s, const char *path) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n <= 0) {
        free_split(segs, copy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int pfd = resolve_parent(im, segs, n, &err);
    if (pfd < 0) {
        free_split(segs, copy);
        return err;
    }
    struct stat st;
    int rc = fstatat(pfd, segs[n - 1], &st, AT_SYMLINK_NOFOLLOW);
    if (rc != 0) {
        int e = errno;
        close(pfd);
        free_split(segs, copy);
        return e == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
    }
    int urc;
    if (S_ISDIR(st.st_mode)) {
        urc = unlinkat(pfd, segs[n - 1], AT_REMOVEDIR);
        if (urc != 0 && errno == ENOTEMPTY) {
            /* The members are gone but their dead-prop sidecars
               remain in <path>/.alldav.d (hidden from listings);
               purge that internals tree and retry the rmdir. A
               genuinely non-empty directory still fails. Built
               from the (possibly rewritten) segments so virtual
               scheduling collections purge their backing tree,
               never a same-named user directory. */
            ad_buf_t pb;
            ad_buf_init(&pb);
            ad_buf_append_str(&pb, im->root);
            for (int i = 0; i < n; i++) {
                ad_buf_append_char(&pb, '/');
                ad_buf_append_str(&pb, segs[i]);
            }
            ad_buf_append_str(&pb, "/.alldav.d");
            if (pb.data)
                (void)rm_tree_path(pb.data, 0);
            ad_buf_free(&pb);
            urc = unlinkat(pfd, segs[n - 1], AT_REMOVEDIR);
        }
    } else {
        urc = unlinkat(pfd, segs[n - 1], 0);
    }
    int e = errno;
    close(pfd);
    free_split(segs, copy);
    if (urc != 0)
        return e == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
    /* drop the removed resource's own dead-prop sidecar */
    sidecar_remove(im, path);
    collinfo_remove(im, path);
    dav_search_index_remove(s, path);
    return DAV_OK;
}

/* ---- dead-prop sidecar lifecycle (move/copy/delete) ----
 * Sidecars are plain paths under im->root (see props_path_for below);
 * these helpers are declared here because copy/move/delete precede it. */
static char *props_path_for(fs_impl_t *im, const char *path);
static char *collinfo_path_for(fs_impl_t *im, const char *path);
static dav_err_t collinfo_set(fs_impl_t *im, const char *path, const char *key, const char *value);
static bool fs_coll_prop_key(const char *ns_uri, const char *local, const char **key_out);

static int copy_file_path(const char *spath, const char *dpath) {
    int sfd = open(spath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0)
        return -1;
    int dfd = open(dpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    char buf[65536];
    ssize_t r;
    int bad = 0;
    while ((r = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(dfd, buf + off, (size_t)(r - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                bad = 1;
                break;
            }
            off += w;
        }
        if (bad)
            break;
    }
    if (r < 0)
        bad = 1;
    close(sfd);
    if (close(dfd) != 0)
        bad = 1;
    return bad ? -1 : 0;
}

static void mkdir_parent_of(const char *path) {
    char *slash = (char *)strrchr(path, '/');
    if (!slash)
        return;
    char saved = *slash;
    *slash = '\0';
    mkdir_p_global(path);
    *slash = saved;
}

/* Copy src's dead-prop sidecar (if any) to dst. 0 ok / no sidecar. */
static int sidecar_copy(fs_impl_t *im, const char *src, const char *dst) {
    char *sp = props_path_for(im, src);
    char *dp = props_path_for(im, dst);
    if (!sp || !dp) {
        free(sp);
        free(dp);
        return -1;
    }
    if (access(sp, F_OK) != 0) {
        free(sp);
        free(dp);
        return 0;
    }
    mkdir_parent_of(dp);
    int rc = copy_file_path(sp, dp);
    free(sp);
    free(dp);
    return rc;
}

/* Rename src's sidecar to dst's location (best effort). */
static void sidecar_move(fs_impl_t *im, const char *src, const char *dst) {
    char *sp = props_path_for(im, src);
    char *dp = props_path_for(im, dst);
    if (!sp || !dp) {
        free(sp);
        free(dp);
        return;
    }
    if (access(sp, F_OK) == 0) {
        mkdir_parent_of(dp);
        (void)rename(sp, dp);
    }
    free(sp);
    free(dp);
}

/* Unlink src's sidecar (best effort). */
static void sidecar_remove(fs_impl_t *im, const char *path) {
    char *sp = props_path_for(im, path);
    if (sp) {
        (void)unlink(sp);
        free(sp);
    }
}

static dav_err_t fs_delete_recursive(dav_store_t *s, const char *path) {
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = s->ops->stat(s, path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        return e;
    }
    bool is_coll = meta.kind == DAV_RES_COLLECTION;
    dav_meta_free(&meta);
    if (!is_coll) {
        dav_err_t re = s->ops->remove(s, path);
        if (re == DAV_OK)
            sidecar_remove((fs_impl_t *)s->impl, path);
        return re;
    }
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    e = s->ops->list(s, path, &kids, &nk);
    if (e != DAV_OK)
        return e;
    for (size_t i = 0; i < nk; i++) {
        dav_err_t ce = fs_delete_recursive(s, kids[i].path);
        dav_meta_free(&kids[i]);
        if (ce != DAV_OK) {
            for (size_t k = i + 1; k < nk; k++)
                dav_meta_free(&kids[k]);
            free(kids);
            return ce;
        }
    }
    free(kids);
    {
        dav_err_t re = s->ops->remove(s, path);
        if (re == DAV_OK) {
            sidecar_remove((fs_impl_t *)s->impl, path);
            collinfo_remove((fs_impl_t *)s->impl, path);
        }
        return re;
    }
}

/* Errnos that mean "cloning is not available here" (filesystem,
 * kernel, or mount), as opposed to a genuine copy failure: the
 * caller falls back to a byte copy, truncating the destination
 * first so no partial clone bytes survive. */
static bool clone_unsupported_errno(int e) {
    return e == ENOSYS || e == ENOTTY || e == EOPNOTSUPP || e == EINVAL || e == EXDEV ||
           e == EBADF || e == ETXTBSY || e == EPERM || e == EACCES;
}

/* Try to clone sfd's contents into dfd (already created/truncated,
 * positioned at 0) via a filesystem reflink. Returns 1 cloned,
 * 0 unsupported here (caller byte-copies), -1 genuine failure
 * (errno preserved). Zero-length sources are left to the caller:
 * an empty truncation is already the correct result. */
int dav_clone_file_fd(int sfd, int dfd) {
    struct stat st;
    if (fstat(sfd, &st) != 0)
        return -1;
    if (st.st_size == 0)
        return 0;
    /* The destination may hold a partial attempt from a previous
     * mechanism; every path below either clones beyond the current
     * length by truncation semantics or starts from a fresh size. */
    if (ftruncate(dfd, 0) != 0)
        return -1;
    if ((lseek(sfd, 0, SEEK_SET) < 0) || (lseek(dfd, 0, SEEK_SET) < 0))
        return -1;
    /* FreeBSD has no FICLONE; copy_file_range is its clone path.
     * Both mechanisms are attempted when available (FICLONE first
     * on Linux, where it is the only true reflink; copy_file_range
     * is the kernel-copy fallback that may still clone). */
#if defined(ALLDAV_HAVE_FICLONE)
    if (ioctl(dfd, FICLONE, sfd) == 0)
        return 1;
    if (!clone_unsupported_errno(errno))
        return -1;
    /* FICLONE unsupported here: fall through to copy_file_range
     * when present (it may still clone on kernels that lack the
     * ioctl), else to the caller's byte loop on a fresh truncate. */
    if (ftruncate(dfd, 0) != 0)
        return -1;
    if (lseek(dfd, 0, SEEK_SET) < 0)
        return -1;
#endif
#if defined(ALLDAV_HAVE_COPY_FILE_RANGE)
    {
        uint64_t left = (uint64_t)st.st_size;
        while (left > 0) {
            size_t want = left > (uint64_t)1 << 30 ? (size_t)1 << 30 : (size_t)left;
            ssize_t n = copy_file_range(sfd, NULL, dfd, NULL, want, 0);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (clone_unsupported_errno(errno)) {
                    if (ftruncate(dfd, 0) != 0)
                        return -1;
                    if (lseek(dfd, 0, SEEK_SET) < 0)
                        return -1;
                    if (lseek(sfd, 0, SEEK_SET) < 0)
                        return -1;
                    return 0;
                }
                return -1;
            }
            if (n == 0)
                break; /* EOF reached early: treat as complete */
            left -= (uint64_t)n;
        }
        return 1;
    }
#elif !defined(ALLDAV_HAVE_FICLONE)
    (void)sfd;
    (void)dfd;
    return 0;
#else
    /* FICLONE was attempted and refused as unsupported, and no
     * copy_file_range exists to retry with: byte-copy fallback. */
    if (lseek(sfd, 0, SEEK_SET) < 0)
        return -1;
    return 0;
#endif
}

static int copy_file_fd(int spfd, const char *sname, int dpfd, const char *dname) {
    int sfd = openat(spfd, sname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0)
        return -1;
    int dfd = openat(dpfd, dname, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    /* Reflink fast path (COPY of large files; version snapshots
     * ride the same store copy). Unsupported filesystems fall
     * through to the byte loop below on a truncated destination. */
    {
        int cloned = dav_clone_file_fd(sfd, dfd);
        if (cloned > 0) {
            close(sfd);
            if (close(dfd) != 0)
                return -1;
            return 0;
        }
        if (cloned < 0) {
            close(sfd);
            close(dfd);
            return -1;
        }
        /* dav_clone_file_fd left both fds positioned for the byte loop
         * (source at 0, destination truncated at 0); rewind the
         * source defensively in case a probe moved it. */
        if (lseek(sfd, 0, SEEK_SET) < 0) {
            close(sfd);
            close(dfd);
            return -1;
        }
    }
    int rc = dav_copy_bytes_fd(sfd, dfd);
    close(sfd);
    if (close(dfd) != 0)
        rc = -1;
    return rc;
}

/* Byte-copy sfd (at 0) into dfd (truncated, at 0): the fallback
 * shared by the fs store copy and the Nextcloud version
 * snapshots. Returns 0 ok, -1 on failure. */
int dav_copy_bytes_fd(int sfd, int dfd) {
    char buf[65536];
    ssize_t r;
    int bad = 0;
    while ((r = read(sfd, buf, sizeof(buf))) > 0) {
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(dfd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                bad = 1;
                break;
            }
            off += (size_t)w;
        }
        if (bad)
            break;
    }
    if (r < 0)
        bad = 1;
    return bad ? -1 : 0;
}

static dav_err_t copy_tree(fs_impl_t *im, dav_store_t *store, const char *src, const char *dst,
                           int depth) {
    dav_meta_t sm;
    dav_meta_init(&sm);
    dav_err_t sr = fill_meta(im, src, &sm);
    if (sr != DAV_OK) {
        dav_meta_free(&sm);
        return sr;
    }
    bool is_coll = sm.kind == DAV_RES_COLLECTION;
    dav_meta_free(&sm);
    if (!is_coll || depth == 0) {
        char **dsegs = NULL, *dcopy = NULL;
        int dn = split_path(im, dst, &dsegs, &dcopy);
        if (dn <= 0) {
            free_split(dsegs, dcopy);
            return DAV_ERR_INVALID;
        }
        dav_err_t err = DAV_OK;
        int dpfd = resolve_parent(im, dsegs, dn, &err);
        if (dpfd < 0) {
            free_split(dsegs, dcopy);
            return err;
        }
        if (!is_coll) {
            char **ssegs = NULL, *scopy = NULL;
            int sn = split_path(im, src, &ssegs, &scopy);
            if (sn <= 0) {
                free_split(ssegs, scopy);
                close(dpfd);
                free_split(dsegs, dcopy);
                return DAV_ERR_INVALID;
            }
            dav_err_t err2 = DAV_OK;
            int spfd = resolve_parent(im, ssegs, sn, &err2);
            if (spfd < 0) {
                free_split(ssegs, scopy);
                close(dpfd);
                free_split(dsegs, dcopy);
                return err2;
            }
            int rc = copy_file_fd(spfd, ssegs[sn - 1], dpfd, dsegs[dn - 1]);
            close(spfd);
            close(dpfd);
            free_split(ssegs, scopy);
            free_split(dsegs, dcopy);
            if (rc != 0)
                return DAV_ERR_IO;
            /* dead props travel with the resource */
            if (sidecar_copy(im, src, dst) != 0)
                return DAV_ERR_IO;
            return collinfo_copy(im, src, dst) == 0 ? DAV_OK : DAV_ERR_IO;
        }
        int rc = mkdirat(dpfd, dsegs[dn - 1], 0755);
        close(dpfd);
        free_split(dsegs, dcopy);
        if (rc != 0)
            return DAV_ERR_IO;
        if (sidecar_copy(im, src, dst) != 0)
            return DAV_ERR_IO;
        return collinfo_copy(im, src, dst) == 0 ? DAV_OK : DAV_ERR_IO;
    }
    /* collection: create dst dir, copy children */
    {
        char **dsegs = NULL, *dcopy = NULL;
        int dn = split_path(im, dst, &dsegs, &dcopy);
        if (dn <= 0) {
            free_split(dsegs, dcopy);
            return DAV_ERR_INVALID;
        }
        dav_err_t err = DAV_OK;
        int dpfd = resolve_parent(im, dsegs, dn, &err);
        if (dpfd < 0) {
            free_split(dsegs, dcopy);
            return err;
        }
        int rc = mkdirat(dpfd, dsegs[dn - 1], 0755);
        close(dpfd);
        free_split(dsegs, dcopy);
        if (rc != 0)
            return DAV_ERR_IO;
        if (sidecar_copy(im, src, dst) != 0)
            return DAV_ERR_IO;
        if (collinfo_copy(im, src, dst) != 0)
            return DAV_ERR_IO;
    }
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    dav_err_t e = store->ops->list(store, src, &kids, &nk);
    if (e != DAV_OK)
        return e;
    for (size_t i = 0; i < nk; i++) {
        size_t need = strlen(dst) + 1 + strlen(kids[i].path) + 300;
        char *cdst = malloc(need);
        if (!cdst) {
            for (size_t k = i; k < nk; k++)
                dav_meta_free(&kids[k]);
            free(kids);
            return DAV_ERR_NOMEM;
        }
        /* kids[i].path is full src-prefixed path; dst child = dst + suffix */
        const char *suffix = kids[i].path + strlen(src);
        while (*suffix == '/')
            suffix++;
        snprintf(cdst, need, "%s/%s", dst, suffix);
        dav_err_t cr = copy_tree(im, store, kids[i].path, cdst, depth);
        free(cdst);
        dav_meta_free(&kids[i]);
        if (cr != DAV_OK) {
            for (size_t k = i + 1; k < nk; k++)
                dav_meta_free(&kids[k]);
            free(kids);
            return cr;
        }
    }
    free(kids);
    return DAV_OK;
}

static dav_err_t fs_move(dav_store_t *s, const char *src, const char *dst, bool overwrite) {
    (void)overwrite; /* core already deleted dst when overwriting */
    fs_impl_t *im = (fs_impl_t *)s->impl;
    /* The virtual scheduling collections themselves cannot be
       moved (or moved onto); their members move freely. */
    if (im->sched_virtual && !im->is_vdir && (sched_reserved_path(src) || sched_reserved_path(dst)))
        return DAV_ERR_FORBIDDEN;
    char **ssegs = NULL, *scopy = NULL;
    int sn = split_path(im, src, &ssegs, &scopy);
    char **dsegs = NULL, *dcopy = NULL;
    int dn = split_path(im, dst, &dsegs, &dcopy);
    if (sn <= 0 || dn <= 0) {
        free_split(ssegs, scopy);
        free_split(dsegs, dcopy);
        return DAV_ERR_INVALID;
    }
    dav_err_t err = DAV_OK;
    int spfd = resolve_parent(im, ssegs, sn, &err);
    if (spfd < 0) {
        free_split(ssegs, scopy);
        free_split(dsegs, dcopy);
        return err;
    }
    int dpfd = resolve_parent(im, dsegs, dn, &err);
    if (dpfd < 0) {
        close(spfd);
        free_split(ssegs, scopy);
        free_split(dsegs, dcopy);
        return err;
    }
    int rc = renameat(spfd, ssegs[sn - 1], dpfd, dsegs[dn - 1]);
    int e = errno;
    close(spfd);
    close(dpfd);
    free_split(ssegs, scopy);
    free_split(dsegs, dcopy);
    if (rc == 0) {
        /* children carry their own sidecars inside the moved tree; only
           this resource's sidecars (in the parent's .alldav.d) move too */
        sidecar_move(im, src, dst);
        collinfo_move(im, src, dst);
        dav_search_index_move(s, src, dst);
        return DAV_OK;
    }
    if (e == EXDEV) {
        dav_err_t cr = copy_tree(im, s, src, dst, -1);
        if (cr != DAV_OK)
            return cr;
        dav_search_index_remove(s, src);
        dav_search_index_path(s, dst);
        return fs_delete_recursive(s, src);
    }
    return e == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
}

static dav_err_t fs_copy(dav_store_t *s, const char *src, const char *dst, bool overwrite,
                         int depth) {
    (void)overwrite;
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (im->sched_virtual && !im->is_vdir && (sched_reserved_path(src) || sched_reserved_path(dst)))
        return DAV_ERR_FORBIDDEN;
    dav_meta_t dm;
    dav_meta_init(&dm);
    if (fill_meta(im, dst, &dm) == DAV_OK) {
        dav_meta_free(&dm);
        return DAV_ERR_EXISTS;
    }
    dav_meta_free(&dm);
    {
        dav_err_t cr = copy_tree(im, s, src, dst, depth);
        if (cr == DAV_OK)
            dav_search_index_path(s, dst);
        return cr;
    }
}

/* ---- dead properties: per-resource sidecar files ----
 * <parent>/.alldav.d/<base>.props, lines "ns-uri<TAB>qname<TAB>escaped-value"
 * (legacy two-field "qname<TAB>escaped-value" lines read back with empty ns).
 * The .alldav.d directory is managed (dot-prefixed) so DAV never lists it. */

static char *props_path_for(fs_impl_t *im, const char *path) {
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n < 0) {
        free_split(segs, copy);
        return NULL;
    }
    ad_buf_t b;
    ad_buf_init(&b);
    ad_buf_append_str(&b, im->root);
    if (n == 0) {
        ad_buf_append_str(&b, "/.alldav.d/.root.props");
        free_split(segs, copy);
        return b.data;
    }
    for (int i = 0; i < n - 1; i++) {
        ad_buf_append_char(&b, '/');
        ad_buf_append_str(&b, segs[i]);
    }
    ad_buf_append_str(&b, "/.alldav.d/");
    ad_buf_append_str(&b, segs[n - 1]);
    ad_buf_append_str(&b, ".props");
    free_split(segs, copy);
    return b.data;
}

/* Collection-info sidecar path (see the collinfo block below
 * fs_props_set for the format). */
static char *collinfo_path_for(fs_impl_t *im, const char *path) {
    char **segs = NULL;
    char *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n < 0) {
        free_split(segs, copy);
        return NULL;
    }
    ad_buf_t b;
    ad_buf_init(&b);
    ad_buf_append_str(&b, im->root);
    if (n == 0) {
        ad_buf_append_str(&b, "/.alldav.d/.root.collinfo");
        free_split(segs, copy);
        return b.data;
    }
    for (int i = 0; i < n - 1; i++) {
        ad_buf_append_char(&b, '/');
        ad_buf_append_str(&b, segs[i]);
    }
    ad_buf_append_str(&b, "/.alldav.d/");
    ad_buf_append_str(&b, segs[n - 1]);
    ad_buf_append_str(&b, ".collinfo");
    free_split(segs, copy);
    return b.data;
}

/* read_lines_at: read_lines relative to an open directory handle
 * (the listing's .alldav.d fd): same line grammar, no path walks.
 * Returns 1 = ENOENT, 0 ok, -1 error/OOM. */
static int read_lines_at(int dirfd, const char *name, char ***lines_out, size_t *n_out) {
    *lines_out = NULL;
    *n_out = 0;
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    char **arr = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t r;
    while ((r = getline(&line, &lcap, f)) > 0) {
        while (r > 0 && (line[r - 1] == '\n' || line[r - 1] == '\r'))
            line[--r] = '\0';
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            char **na = realloc(arr, nc * sizeof(char *));
            if (!na) {
                free(line);
                fclose(f);
                return -1;
            }
            arr = na;
            cap = nc;
        }
        arr[n++] = strdup(line);
    }
    free(line);
    fclose(f);
    *lines_out = arr;
    *n_out = n;
    return 0;
}

static int read_lines(const char *path, char ***lines_out, size_t *n_out) {
    *lines_out = NULL;
    *n_out = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    char **arr = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t r;
    while ((r = getline(&line, &lcap, f)) > 0) {
        while (r > 0 && (line[r - 1] == '\n' || line[r - 1] == '\r'))
            line[--r] = '\0';
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            char **na = realloc(arr, nc * sizeof(char *));
            if (!na) {
                free(line);
                fclose(f);
                return -1;
            }
            arr = na;
            cap = nc;
        }
        arr[n++] = strdup(line);
    }
    free(line);
    fclose(f);
    *lines_out = arr;
    *n_out = n;
    return 0;
}

static void free_lines(char **arr, size_t n) {
    if (!arr)
        return;
    for (size_t i = 0; i < n; i++)
        free(arr[i]);
    free(arr);
}

static char *unescape_prop_value(const char *v) {
    char *r = strdup(v);
    if (!r)
        return NULL;
    char *w = r;
    for (char *p = r; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n')
                *w++ = '\n';
            else if (*p == 't')
                *w++ = '\t';
            else
                *w++ = *p;
        } else {
            *w++ = *p;
        }
    }
    *w = '\0';
    return r;
}

static char *escape_prop_value(const char *v) {
    ad_buf_t b;
    ad_buf_init(&b);
    for (const char *p = v; *p; p++) {
        if (*p == '\\')
            ad_buf_append_str(&b, "\\\\");
        else if (*p == '\n')
            ad_buf_append_str(&b, "\\n");
        else if (*p == '\t')
            ad_buf_append_str(&b, "\\t");
        else
            ad_buf_append_char(&b, *p);
    }
    return b.data ? b.data : strdup("");
}

/* Parse sidecar lines ("ns<TAB>qname<TAB>value", legacy two-field
 * "qname<TAB>value") into out. Lines without a TAB are skipped.
 * Shared by fs_props_get_all and the fs_list preload so both read
 * byte-identical props. Returns 0 ok, -1 on allocation failure
 * (props already added stay in out; callers free/reset). */
static int fs_props_parse_lines(char **lines, size_t n, dav_prop_list_t *out) {
    for (size_t i = 0; i < n; i++) {
        char *tab = strchr(lines[i], '\t');
        if (!tab)
            continue;
        *tab = '\0';
        const char *ns_uri = "";
        const char *rest = tab + 1;
        char *tab2 = (char *)strchr(rest, '\t');
        const char *qname;
        const char *val;
        if (tab2) {
            *tab2 = '\0';
            ns_uri = lines[i];
            qname = rest;
            val = tab2 + 1;
        } else {
            qname = lines[i];
            val = rest;
        }
        const char *colon = strrchr(qname, ':');
        const char *local = colon ? colon + 1 : qname;
        char *v = unescape_prop_value(val);
        if (!v || dav_props_add(out, qname, ns_uri, local, v) != 0) {
            free(v);
            return -1;
        }
    }
    return 0;
}

/* Read one sidecar by path into out (fs_props_get_all body). */
static dav_err_t fs_props_get_all(dav_store_t *s, const char *path, dav_prop_list_t *out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char *pp = props_path_for(im, path);
    if (!pp)
        return DAV_ERR_NOMEM;
    char **lines = NULL;
    size_t n = 0;
    int r = read_lines(pp, &lines, &n);
    free(pp);
    if (r == 1)
        return DAV_OK;
    if (r != 0)
        return DAV_ERR_IO;
    int rc = fs_props_parse_lines(lines, n, out);
    free_lines(lines, n);
    return rc == 0 ? DAV_OK : DAV_ERR_NOMEM;
}

static dav_err_t fs_props_set(dav_store_t *s, const char *path, const char *qname,
                              const char *ns_uri, const char *local, const char *value) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (!im->is_vdir) {
        const char *ckey = NULL;
        if (fs_coll_prop_key(ns_uri, local, &ckey))
            return collinfo_set(im, path, ckey, value);
    }
    (void)local;
    char *pp = props_path_for(im, path);
    if (!pp)
        return DAV_ERR_NOMEM;
    char **lines = NULL;
    size_t n = 0;
    int r = read_lines(pp, &lines, &n);
    if (r < 0) {
        free(pp);
        return DAV_ERR_IO;
    }
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        char *tab = strchr(lines[i], '\t');
        /* key is the last field before the value: legacy "qname<TAB>val",
           current "ns<TAB>qname<TAB>val" */
        const char *key_of = lines[i];
        size_t klen = 0;
        if (tab) {
            char *tab2 = strchr(tab + 1, '\t');
            if (tab2) {
                key_of = tab + 1;
                klen = (size_t)(tab2 - key_of);
            } else {
                klen = (size_t)(tab - lines[i]);
            }
        }
        /* match on (ns,qname): a legacy line has no ns field (matches only
           an empty-ns set); a current line must match both fields */
        bool key_match = false;
        if (tab) {
            char *tab2b = strchr(tab + 1, '\t');
            if (tab2b) {
                size_t nlen = (size_t)(tab - lines[i]);
                const char *lns = ns_uri ? ns_uri : "";
                key_match = strlen(lns) == nlen && memcmp(lines[i], lns, nlen) == 0 &&
                            strlen(qname) == klen && memcmp(key_of, qname, klen) == 0;
            } else {
                key_match = (!ns_uri || !ns_uri[0]) && strlen(qname) == klen &&
                            memcmp(key_of, qname, klen) == 0;
            }
        }
        if (key_match) {
            found = true;
            if (!value) {
                free(lines[i]);
                memmove(&lines[i], &lines[i + 1], (n - i - 1) * sizeof(char *));
                n--;
                i--;
            } else {
                char *esc = escape_prop_value(value);
                if (!esc) {
                    free_lines(lines, n);
                    free(pp);
                    return DAV_ERR_NOMEM;
                }
                ad_buf_t b;
                ad_buf_init(&b);
                ad_buf_append_str(&b, ns_uri ? ns_uri : "");
                ad_buf_append_char(&b, '\t');
                ad_buf_append_str(&b, qname);
                ad_buf_append_char(&b, '\t');
                ad_buf_append_str(&b, esc);
                free(esc);
                free(lines[i]);
                lines[i] = b.data ? b.data : strdup("");
            }
            break;
        }
    }
    if (!found && value) {
        char *esc = escape_prop_value(value);
        if (!esc) {
            free_lines(lines, n);
            free(pp);
            return DAV_ERR_NOMEM;
        }
        ad_buf_t b;
        ad_buf_init(&b);
        ad_buf_append_str(&b, ns_uri ? ns_uri : "");
        ad_buf_append_char(&b, '\t');
        ad_buf_append_str(&b, qname);
        ad_buf_append_char(&b, '\t');
        ad_buf_append_str(&b, esc);
        free(esc);
        char **nl = realloc(lines, (n + 1) * sizeof(char *));
        if (!nl) {
            free(b.data);
            free_lines(lines, n);
            free(pp);
            return DAV_ERR_NOMEM;
        }
        lines = nl;
        lines[n++] = b.data ? b.data : strdup("");
    }
    {
        char *slash = strrchr(pp, '/');
        if (slash) {
            char saved = *slash;
            *slash = '\0';
            mkdir_p_global(pp);
            *slash = saved;
        }
    }
    FILE *f = fopen(pp, "w");
    if (!f) {
        free_lines(lines, n);
        free(pp);
        return DAV_ERR_IO;
    }
    for (size_t i = 0; i < n; i++)
        fprintf(f, "%s\n", lines[i]);
    fclose(f);
    free_lines(lines, n);
    free(pp);
    return DAV_OK;
}

/* ---- collection-info sidecar (typed collections on the plain fs
 * store, mirroring .Radicale.props for vdir) ----
 * <parent>/.alldav.d/<base>.collinfo, lines "key<TAB>escaped-value"
 * with the same escaping as the dead-prop sidecar. Keys are the flat
 * collection keys the core consumes (tag, displayname,
 * calendar-timezone, calendar-color, calendar-order,
 * supported-calendar-component-set, schedule-kind,
 * schedule-calendar-transp, schedule-default-calendar-URL,
 * description); unknown keys are preserved verbatim across rewrites. */

static dav_err_t collinfo_write_lines(fs_impl_t *im, const char *path, char **lines, size_t n) {
    char *pp = collinfo_path_for(im, path);
    if (!pp)
        return DAV_ERR_NOMEM;
    mkdir_parent_of(pp);
    FILE *f = fopen(pp, "w");
    if (!f) {
        free(pp);
        return DAV_ERR_IO;
    }
    for (size_t i = 0; i < n; i++)
        fprintf(f, "%s\n", lines[i]);
    fclose(f);
    free(pp);
    return DAV_OK;
}

/* Load the collinfo lines for path. Returns 1 when no file exists
 * (*lines_out NULL, *n_out 0), 0 on success, -1 on IO error. */
static int collinfo_load(fs_impl_t *im, const char *path, char ***lines_out, size_t *n_out) {
    *lines_out = NULL;
    *n_out = 0;
    char *pp = collinfo_path_for(im, path);
    if (!pp)
        return -1;
    int r = read_lines(pp, lines_out, n_out);
    free(pp);
    return r;
}

/* Find key in loaded lines. Returns 1 found (*val_out malloc'd,
 * unescaped), 0 absent, -1 nomem. */
static int collinfo_get(char **lines, size_t n, const char *key, char **val_out) {
    *val_out = NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; i < n; i++) {
        if (strncmp(lines[i], key, klen) == 0 && lines[i][klen] == '\t') {
            *val_out = unescape_prop_value(lines[i] + klen + 1);
            return *val_out ? 1 : -1;
        }
    }
    return 0;
}

/* Set (value non-NULL) or clear (value NULL) one collinfo key. */
static dav_err_t collinfo_set(fs_impl_t *im, const char *path, const char *key, const char *value) {
    char **lines = NULL;
    size_t n = 0;
    int r = collinfo_load(im, path, &lines, &n);
    if (r < 0)
        return DAV_ERR_IO;
    size_t klen = strlen(key);
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        if (strncmp(lines[i], key, klen) == 0 && lines[i][klen] == '\t') {
            found = true;
            if (value) {
                char *esc = escape_prop_value(value);
                if (!esc) {
                    free_lines(lines, n);
                    return DAV_ERR_NOMEM;
                }
                ad_buf_t b;
                ad_buf_init(&b);
                ad_buf_append_str(&b, key);
                ad_buf_append_char(&b, '\t');
                ad_buf_append_str(&b, esc);
                free(esc);
                free(lines[i]);
                lines[i] = b.data ? b.data : strdup("");
                if (!lines[i]) {
                    free_lines(lines, n);
                    return DAV_ERR_NOMEM;
                }
            } else {
                free(lines[i]);
                memmove(&lines[i], &lines[i + 1], (n - i - 1) * sizeof(char *));
                n--;
            }
            break;
        }
    }
    if (!found) {
        if (!value) {
            /* clearing an absent key: no write needed */
            free_lines(lines, n);
            return DAV_OK;
        }
        char *esc = escape_prop_value(value);
        if (!esc) {
            free_lines(lines, n);
            return DAV_ERR_NOMEM;
        }
        ad_buf_t b;
        ad_buf_init(&b);
        ad_buf_append_str(&b, key);
        ad_buf_append_char(&b, '\t');
        ad_buf_append_str(&b, esc);
        free(esc);
        char **nl = realloc(lines, (n + 1) * sizeof(char *));
        if (!nl) {
            ad_buf_free(&b);
            free_lines(lines, n);
            return DAV_ERR_NOMEM;
        }
        lines = nl;
        lines[n++] = b.data ? b.data : strdup("");
        if (!lines[n - 1]) {
            free_lines(lines, n);
            return DAV_ERR_NOMEM;
        }
    }
    dav_err_t e = collinfo_write_lines(im, path, lines, n);
    free_lines(lines, n);
    return e;
}

/* Parse the mkcol_ex extra fragment: the bridge emits strict
 * "key":"value" pairs joined by commas (mkcol_extra_json escapes
 * values as JSON strings). Malformed input yields -1 (caller then
 * persists the tag only, mirroring vdir's silent merge). */
struct collinfo_kv {
    char *key;
    char *val;
};

static void cf_skipws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r')
        (*p)++;
}

static int cf_parse_string(const char **p, ad_buf_t *out) {
    if (**p != '"')
        return -1;
    (*p)++;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c == '\\') {
            (*p)++;
            char e = **p;
            if (!e)
                return -1;
            switch (e) {
            case '"':
                ad_buf_append_char(out, '"');
                break;
            case '\\':
                ad_buf_append_char(out, '\\');
                break;
            case '/':
                ad_buf_append_char(out, '/');
                break;
            case 'b':
                ad_buf_append_char(out, '\b');
                break;
            case 'f':
                ad_buf_append_char(out, '\f');
                break;
            case 'n':
                ad_buf_append_char(out, '\n');
                break;
            case 'r':
                ad_buf_append_char(out, '\r');
                break;
            case 't':
                ad_buf_append_char(out, '\t');
                break;
            case 'u': {
                unsigned cp = 0;
                for (int k = 1; k <= 4; k++) {
                    char h = (*p)[k];
                    cp <<= 4;
                    if (h >= '0' && h <= '9')
                        cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f')
                        cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F')
                        cp |= (unsigned)(h - 'A' + 10);
                    else
                        return -1;
                }
                *p += 4;
                if (cp < 0x80)
                    ad_buf_append_char(out, (char)cp);
                else if (cp < 0x800) {
                    ad_buf_append_char(out, (char)(0xC0 | (cp >> 6)));
                    ad_buf_append_char(out, (char)(0x80 | (cp & 0x3F)));
                } else {
                    ad_buf_append_char(out, (char)(0xE0 | (cp >> 12)));
                    ad_buf_append_char(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
                    ad_buf_append_char(out, (char)(0x80 | (cp & 0x3F)));
                }
                break;
            }
            default:
                return -1;
            }
            (*p)++;
        } else {
            ad_buf_append_char(out, (char)c);
            (*p)++;
        }
    }
    if (**p != '"')
        return -1;
    (*p)++;
    return 0;
}

static void collinfo_kv_free(struct collinfo_kv *kv, size_t n) {
    for (size_t i = 0; i < n; i++) {
        free(kv[i].key);
        free(kv[i].val);
    }
    free(kv);
}

static int collinfo_parse_extra(const char *extra, struct collinfo_kv **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    if (!extra || !extra[0])
        return 0;
    const char *p = extra;
    struct collinfo_kv *arr = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        cf_skipws(&p);
        ad_buf_t kb;
        ad_buf_init(&kb);
        if (cf_parse_string(&p, &kb) != 0) {
            ad_buf_free(&kb);
            collinfo_kv_free(arr, n);
            return -1;
        }
        cf_skipws(&p);
        if (*p != ':') {
            ad_buf_free(&kb);
            collinfo_kv_free(arr, n);
            return -1;
        }
        p++;
        cf_skipws(&p);
        ad_buf_t vb;
        ad_buf_init(&vb);
        if (cf_parse_string(&p, &vb) != 0) {
            ad_buf_free(&kb);
            ad_buf_free(&vb);
            collinfo_kv_free(arr, n);
            return -1;
        }
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            struct collinfo_kv *na = realloc(arr, nc * sizeof(*na));
            if (!na) {
                ad_buf_free(&kb);
                ad_buf_free(&vb);
                collinfo_kv_free(arr, n);
                return -1;
            }
            arr = na;
            cap = nc;
        }
        arr[n].key = kb.data ? kb.data : strdup("");
        arr[n].val = vb.data ? vb.data : strdup("");
        if (!arr[n].key || !arr[n].val) {
            free(arr[n].key);
            free(arr[n].val);
            ad_buf_free(&kb);
            ad_buf_free(&vb);
            collinfo_kv_free(arr, n);
            return -1;
        }
        kb.data = NULL;
        vb.data = NULL;
        n++;
        cf_skipws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        break;
    }
    *out = arr;
    *nout = n;
    return 0;
}

/* Collection-level DAV properties persisted in the collinfo sidecar:
 * PROPPATCH on collections routes these here so all readers agree
 * (same table as the vdir .Radicale.props routing). */
static bool fs_coll_prop_key(const char *ns_uri, const char *local, const char **key_out) {
    if (strcmp(local, "displayname") == 0 && strcmp(ns_uri, DAV_NS) == 0) {
        *key_out = "displayname";
        return true;
    }
    if (strcmp(ns_uri, DAV_NS_CALDAV) == 0) {
        if (strcmp(local, "calendar-timezone") == 0) {
            *key_out = "calendar-timezone";
            return true;
        }
        if (strcmp(local, "calendar-color") == 0) {
            *key_out = "calendar-color";
            return true;
        }
        if (strcmp(local, "calendar-order") == 0) {
            *key_out = "calendar-order";
            return true;
        }
        if (strcmp(local, "calendar-description") == 0) {
            *key_out = "description";
            return true;
        }
        if (strcmp(local, "schedule-calendar-transp") == 0) {
            *key_out = "schedule-calendar-transp";
            return true;
        }
        if (strcmp(local, "schedule-default-calendar-URL") == 0) {
            *key_out = "schedule-default-calendar-URL";
            return true;
        }
    }
    return false;
}

static dav_err_t fs_collection_info(dav_store_t *s, const char *path, dav_collection_info_t *out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    dav_collection_info_init(out);
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t se = fill_meta(im, path, &m);
    bool is_coll = se == DAV_OK && m.kind == DAV_RES_COLLECTION;
    dav_meta_free(&m);
    if (se != DAV_OK)
        return se;
    out->tag = strdup("");
    if (!out->tag)
        return DAV_ERR_NOMEM;
    if (!is_coll)
        return DAV_OK;
    char **lines = NULL;
    size_t n = 0;
    int r = collinfo_load(im, path, &lines, &n);
    if (r < 0) {
        dav_collection_info_free(out);
        dav_collection_info_init(out);
        return DAV_ERR_IO;
    }
    if (r == 1)
        return DAV_OK;
    struct {
        const char *key;
        const char *qname;
        const char *ns;
        const char *local;
    } propmap[] = {
        {"displayname", "D:displayname", DAV_NS, "displayname"},
        {"calendar-timezone", "C:calendar-timezone", DAV_NS_CALDAV, "calendar-timezone"},
        {"calendar-color", "C:calendar-color", DAV_NS_CALDAV, "calendar-color"},
        {"calendar-order", "C:calendar-order", DAV_NS_CALDAV, "calendar-order"},
        {"schedule-default-calendar-URL", "C:schedule-default-calendar-URL", DAV_NS_CALDAV,
         "schedule-default-calendar-URL"},
        {"description", "C:calendar-description", DAV_NS_CALDAV, "calendar-description"},
    };
    dav_err_t fail = DAV_OK;
    char *v = NULL;
    int gr = collinfo_get(lines, n, "tag", &v);
    if (gr < 0)
        fail = DAV_ERR_NOMEM;
    else if (gr == 1) {
        free(out->tag);
        out->tag = v;
        v = NULL;
    }
    for (size_t i = 0; i < sizeof(propmap) / sizeof(propmap[0]) && fail == DAV_OK; i++) {
        gr = collinfo_get(lines, n, propmap[i].key, &v);
        if (gr < 0) {
            fail = DAV_ERR_NOMEM;
            break;
        }
        if (gr == 1) {
            if (dav_props_add(&out->props, propmap[i].qname, propmap[i].ns, propmap[i].local, v) !=
                0) {
                free(v);
                v = NULL;
                fail = DAV_ERR_NOMEM;
                break;
            }
            v = NULL;
        }
    }
    if (fail == DAV_OK) {
        gr = collinfo_get(lines, n, "supported-calendar-component-set", &v);
        if (gr < 0)
            fail = DAV_ERR_NOMEM;
        else if (gr == 1) {
            out->supported_components = v;
            v = NULL;
        }
    }
    if (fail == DAV_OK) {
        gr = collinfo_get(lines, n, "schedule-kind", &v);
        if (gr < 0)
            fail = DAV_ERR_NOMEM;
        else if (gr == 1) {
            if (strcmp(v, "inbox") == 0)
                out->schedule_kind = 1;
            else if (strcmp(v, "outbox") == 0)
                out->schedule_kind = 2;
            free(v);
            v = NULL;
        }
    }
    if (fail == DAV_OK) {
        gr = collinfo_get(lines, n, "schedule-calendar-transp", &v);
        if (gr < 0)
            fail = DAV_ERR_NOMEM;
        else if (gr == 1) {
            const char *frag = strcmp(v, "transparent") == 0
                                   ? "<C:transparent xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>"
                                   : "<C:opaque xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>";
            char *fv = strdup(frag);
            free(v);
            v = NULL;
            if (!fv || dav_props_add(&out->props, "C:schedule-calendar-transp", DAV_NS_CALDAV,
                                     "schedule-calendar-transp", fv) != 0) {
                free(fv);
                fail = DAV_ERR_NOMEM;
            }
        }
    }
    free(v);
    free_lines(lines, n);
    if (fail != DAV_OK) {
        dav_collection_info_free(out);
        dav_collection_info_init(out);
        return fail;
    }
    return DAV_OK;
}

static dav_err_t fs_mkcol_ex(dav_store_t *s, const char *path, const char *tag,
                             const char *extra_json_pairs) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    dav_err_t e = fs_mkcol(s, path);
    if (e != DAV_OK)
        return e;
    if (tag && tag[0]) {
        e = collinfo_set(im, path, "tag", tag);
        if (e != DAV_OK) {
            (void)fs_remove(s, path);
            return e;
        }
    }
    struct collinfo_kv *kv = NULL;
    size_t nkv = 0;
    if (collinfo_parse_extra(extra_json_pairs, &kv, &nkv) == 0) {
        for (size_t i = 0; i < nkv && e == DAV_OK; i++)
            e = collinfo_set(im, path, kv[i].key, kv[i].val);
        collinfo_kv_free(kv, nkv);
        if (e != DAV_OK) {
            (void)fs_remove(s, path);
            return e;
        }
    }
    return DAV_OK;
}

/* collinfo sidecar lifecycle (move/copy/delete), mirroring the
 * dead-prop sidecar helpers. */
static void collinfo_move(fs_impl_t *im, const char *src, const char *dst) {
    char *sp = collinfo_path_for(im, src);
    char *dp = collinfo_path_for(im, dst);
    if (!sp || !dp) {
        free(sp);
        free(dp);
        return;
    }
    if (access(sp, F_OK) == 0) {
        mkdir_parent_of(dp);
        (void)rename(sp, dp);
    }
    free(sp);
    free(dp);
}

static int collinfo_copy(fs_impl_t *im, const char *src, const char *dst) {
    char *sp = collinfo_path_for(im, src);
    char *dp = collinfo_path_for(im, dst);
    if (!sp || !dp) {
        free(sp);
        free(dp);
        return -1;
    }
    if (access(sp, F_OK) != 0) {
        free(sp);
        free(dp);
        return 0;
    }
    mkdir_parent_of(dp);
    int rc = copy_file_path(sp, dp);
    free(sp);
    free(dp);
    return rc;
}

static void collinfo_remove(fs_impl_t *im, const char *path) {
    char *sp = collinfo_path_for(im, path);
    if (sp) {
        (void)unlink(sp);
        free(sp);
    }
}

static void fs_close(dav_store_t *s) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (s->locks) {
        dav_lock_table_close(s->locks);
        s->locks = NULL;
    }
    if (!im)
        return;
    /* Close cached siblings first (they own their own fds and
       lock tables). No concurrent delivery can be running: the
       store is being torn down by its owner. */
    for (size_t i = 0; i < im->nsiblings; i++)
        dav_store_close(im->siblings[i]);
    free(im->siblings);
    if (im->vdir_root)
        pthread_mutex_destroy(&im->siblings_mu);
    for (size_t i = 0; i < sizeof(im->etag_cache) / sizeof(im->etag_cache[0]); i++)
        free(im->etag_cache[i].etag);
    pthread_mutex_destroy(&im->etag_mu);
    close(im->root_fd);
    free(im->root);
    free(im->uid);
    free(im->vdir_root);
    if (im->vdir) {
        ad_vdir_close(im->vdir);
        free(im->vdir);
    }
    free(im);
    free(s);
}

/* True for per-user fs delegates: the whole store is one
 * principal's private tree (quota roots at "/"). Never set on
 * shared fs stores, vdir (owner_id covers it), or combined. */
static bool fs_single_owner(dav_store_t *s) {
    fs_impl_t *im = s ? (fs_impl_t *)s->impl : NULL;
    return im && im->single_owner;
}

static bool fs_files_only(dav_store_t *s) {
    fs_impl_t *im = s ? (fs_impl_t *)s->impl : NULL;
    return im && im->files_only;
}

static const dav_store_ops_t fs_ops = {
    .stat = fs_stat,
    .list = fs_list,
    .read_all = fs_read_all,
    .open_read = fs_open_read,
    .write_new = fs_write_new,
    .write_new_fd = fs_write_new_fd,
    .mkcol = fs_mkcol,
    .remove = fs_remove,
    .move = fs_move,
    .copy = fs_copy,
    .props_get_all = fs_props_get_all,
    .props_set = fs_props_set,
    .collection_info = fs_collection_info,
    .mkcol_ex = fs_mkcol_ex,
    .single_owner = fs_single_owner,
    .files_only = fs_files_only,
    .tree_bytes = fs_tree_bytes,
    .close = fs_close,
};

/* ---------------- vdir adapter (CalDAV/CardDAV over libvdir) ----------------
 * Store root is the principal dir (collection-root/{uid}); depth-1 paths
 * are collections, depth-2 paths are members. Members go through libvdir
 * (journal + content etags + .Radicale.props); everything else keeps the
 * plain fs behaviour. */

static dav_err_t vdir_map_err(int r) {
    switch (r) {
    case AD_VDIR_OK:
        return DAV_OK;
    case AD_VDIR_ERR_NOTFOUND:
        return DAV_ERR_NOTFOUND;
    case AD_VDIR_ERR_EXISTS:
        return DAV_ERR_EXISTS;
    case AD_VDIR_ERR_BAD_TOKEN:
        return DAV_ERR_BADTOKEN;
    case AD_VDIR_ERR_INVALID:
        return DAV_ERR_INVALID;
    case AD_VDIR_ERR_NOMEM:
        return DAV_ERR_NOMEM;
    default:
        return DAV_ERR_IO;
    }
}

/* Split a vdir store path: returns segment count; segs/copy via split_path.
 * NULL impl: vdir stores never take the scheduling rewrite. */
static int vdir_depth(const char *path, char ***segs_out, char **copy_out) {
    return split_path(NULL, path, segs_out, copy_out);
}

static dav_err_t vdir_write_new(dav_store_t *s, const char *path, const char *data, size_t len,
                                dav_meta_t *meta_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **segs = NULL, *copy = NULL;
    int n = vdir_depth(path, &segs, &copy);
    if (n == 2) {
        char *etag = NULL;
        int r = ad_vdir_write(im->vdir, im->uid, segs[0], segs[1], data, len, &etag);
        free(etag);
        free_split(segs, copy);
        if (r != AD_VDIR_OK)
            return vdir_map_err(r);
        if (meta_out) {
            dav_err_t e = fill_meta(im, path, meta_out);
            return e;
        }
        return DAV_OK;
    }
    free_split(segs, copy);
    return fs_write_new(s, path, data, len, meta_out);
}

/* vdir member writes go through libvdir's whole-buffer API; the
 * adapter spools to a file either way, so reading the spool back
 * here keeps one code path (the copy is bounded by the same
 * [limits] cap the in-memory path used). */
static dav_err_t vdir_write_new_fd(dav_store_t *s, const char *path, int src_fd, uint64_t len,
                                   dav_meta_t *meta_out) {
    if (lseek(src_fd, 0, SEEK_SET) < 0)
        return DAV_ERR_IO;
    ad_buf_t buf;
    ad_buf_init(&buf);
    char chunk[65536];
    uint64_t off = 0;
    while (off < len) {
        size_t want = len - off < sizeof(chunk) ? (size_t)(len - off) : sizeof(chunk);
        ssize_t r = read(src_fd, chunk, want);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            ad_buf_free(&buf);
            return DAV_ERR_IO;
        }
        if (r == 0) {
            ad_buf_free(&buf);
            return DAV_ERR_IO;
        }
        if (ad_buf_append(&buf, chunk, (size_t)r) != 0) {
            ad_buf_free(&buf);
            return DAV_ERR_NOMEM;
        }
        off += (uint64_t)r;
    }
    /* Same over-long-source probe as fs_write_new_fd. */
    {
        char probe;
        if (read(src_fd, &probe, 1) != 0) {
            ad_buf_free(&buf);
            return DAV_ERR_IO;
        }
    }
    dav_err_t e = vdir_write_new(s, path, buf.data ? buf.data : "", buf.len, meta_out);
    ad_buf_free(&buf);
    return e;
}

static int rm_tree_path(const char *dirpath, int depth) {
    if (depth > 12)
        return -1;
    DIR *d = opendir(dirpath);
    if (!d)
        return errno == ENOENT ? 0 : -1;
    struct dirent *de;
    int bad = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char child[4352];
        int wn = snprintf(child, sizeof(child), "%s/%s", dirpath, de->d_name);
        if (wn < 0 || (size_t)wn >= sizeof(child)) {
            bad = 1;
            continue;
        }
        struct stat st;
        if (lstat(child, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (rm_tree_path(child, depth + 1) != 0)
                bad = 1;
        } else if (unlink(child) != 0) {
            bad = 1;
        }
    }
    closedir(d);
    if (rmdir(dirpath) != 0)
        bad = 1;
    return bad ? -1 : 0;
}

/* Purge a vdir collection directory's backend sidecars (props file
 * and cache tree) so the rmdir in fs_remove can succeed. Members
 * were already removed by core recursion. */
static void vdir_purge_collection(fs_impl_t *im, const char *collpath) {
    ad_buf_t pb;
    ad_buf_init(&pb);
    ad_buf_append_str(&pb, im->root);
    ad_buf_append_str(&pb, collpath);
    ad_buf_append_str(&pb, "/.Radicale.props");
    if (pb.data)
        (void)unlink(pb.data);
    ad_buf_free(&pb);
    ad_buf_init(&pb);
    ad_buf_append_str(&pb, im->root);
    ad_buf_append_str(&pb, collpath);
    ad_buf_append_str(&pb, "/.Radicale.cache");
    if (pb.data)
        (void)rm_tree_path(pb.data, 0);
    ad_buf_free(&pb);
}

static dav_err_t vdir_remove(dav_store_t *s, const char *path) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **segs = NULL, *copy = NULL;
    int n = vdir_depth(path, &segs, &copy);
    if (n == 2) {
        /* A subcollection (plain MKCOL below a collection) is a
           directory on disk, not a vdir member: ad_vdir_delete would
           fail on it. Purge + fs_remove like a top collection. */
        dav_meta_t m;
        dav_meta_init(&m);
        dav_err_t se = fill_meta(im, path, &m);
        bool is_coll = se == DAV_OK && m.kind == DAV_RES_COLLECTION;
        dav_meta_free(&m);
        if (is_coll) {
            vdir_purge_collection(im, path);
            free_split(segs, copy);
            dav_err_t e = fs_remove(s, path);
            if (e == DAV_OK)
                sidecar_remove(im, path);
            return e;
        }
        int r = ad_vdir_delete(im->vdir, im->uid, segs[0], segs[1]);
        free_split(segs, copy);
        if (r == AD_VDIR_OK) {
            sidecar_remove(im, path);
            return DAV_OK;
        }
        return vdir_map_err(r);
    }
    if (n == 1) {
        vdir_purge_collection(im, path);
        free_split(segs, copy);
        dav_err_t e = fs_remove(s, path);
        if (e == DAV_OK)
            sidecar_remove(im, path);
        return e;
    }
    free_split(segs, copy);
    return fs_remove(s, path);
}

static dav_err_t vdir_mkcol_ex(dav_store_t *s, const char *path, const char *tag,
                               const char *extra_json_pairs) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **segs = NULL, *copy = NULL;
    int n = vdir_depth(path, &segs, &copy);
    if (n == 0) {
        free_split(segs, copy);
        if (tag) {
            int r = ad_vdir_create_collection(im->vdir, im->uid, "", tag, extra_json_pairs);
            return vdir_map_err(r);
        }
        return DAV_ERR_EXISTS; /* principal always exists */
    }
    if (n == 1) {
        /* libvdir create merges silently; existence is an error here */
        dav_meta_t m;
        dav_meta_init(&m);
        dav_err_t e = fill_meta(im, path, &m);
        dav_meta_free(&m);
        if (e == DAV_OK) {
            free_split(segs, copy);
            return DAV_ERR_EXISTS;
        }
        int r =
            ad_vdir_create_collection(im->vdir, im->uid, segs[0], tag ? tag : "", extra_json_pairs);
        free_split(segs, copy);
        return vdir_map_err(r);
    }
    free_split(segs, copy);
    return fs_mkcol(s, path);
}

static dav_err_t vdir_mkcol(dav_store_t *s, const char *path) {
    return vdir_mkcol_ex(s, path, NULL, NULL);
}

static dav_err_t vdir_move(dav_store_t *s, const char *src, const char *dst, bool overwrite) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **ssegs = NULL, *scopy = NULL, **dsegs = NULL, *dcopy = NULL;
    int sn = split_path(im, src, &ssegs, &scopy);
    int dn = split_path(im, dst, &dsegs, &dcopy);
    dav_err_t rc;
    if (sn == 2 && dn == 2) {
        ad_buf_t content;
        ad_buf_init(&content);
        dav_meta_t m;
        dav_meta_init(&m);
        rc = fs_read_all(s, src, &content, &m);
        dav_meta_free(&m);
        if (rc == DAV_OK) {
            char *etag = NULL;
            int r = ad_vdir_write(im->vdir, im->uid, dsegs[0], dsegs[1],
                                  content.data ? content.data : "", content.len, &etag);
            free(etag);
            rc = vdir_map_err(r);
            if (rc == DAV_OK) {
                sidecar_move(im, src, dst);
                r = ad_vdir_delete(im->vdir, im->uid, ssegs[0], ssegs[1]);
                if (r == AD_VDIR_OK)
                    sidecar_remove(im, src);
            }
        }
        ad_buf_free(&content);
    } else if (sn == 1 && dn == 1) {
        rc = fs_move(s, src, dst, overwrite);
    } else {
        rc = DAV_ERR_INVALID;
    }
    free_split(ssegs, scopy);
    free_split(dsegs, dcopy);
    return rc;
}

static dav_err_t vdir_copy(dav_store_t *s, const char *src, const char *dst, bool overwrite,
                           int depth) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    char **ssegs = NULL, *scopy = NULL, **dsegs = NULL, *dcopy = NULL;
    int sn = split_path(im, src, &ssegs, &scopy);
    int dn = split_path(im, dst, &dsegs, &dcopy);
    dav_err_t rc;
    if (sn == 2 && dn == 2) {
        ad_buf_t content;
        ad_buf_init(&content);
        dav_meta_t m;
        dav_meta_init(&m);
        rc = fs_read_all(s, src, &content, &m);
        dav_meta_free(&m);
        if (rc == DAV_OK) {
            char *etag = NULL;
            int r = ad_vdir_write(im->vdir, im->uid, dsegs[0], dsegs[1],
                                  content.data ? content.data : "", content.len, &etag);
            free(etag);
            rc = vdir_map_err(r);
            if (rc == DAV_OK)
                (void)sidecar_copy(im, src, dst);
        }
        ad_buf_free(&content);
    } else if (sn == 1 && dn == 1) {
        rc = fs_copy(s, src, dst, overwrite, depth);
        if (rc == DAV_OK && depth != 0) {
            /* carry the collection tag/props file with the copy */
            ad_buf_t sb, db;
            ad_buf_init(&sb);
            ad_buf_init(&db);
            ad_buf_append_str(&sb, im->root);
            ad_buf_append_str(&sb, src);
            ad_buf_append_str(&sb, "/.Radicale.props");
            ad_buf_append_str(&db, im->root);
            ad_buf_append_str(&db, dst);
            ad_buf_append_str(&db, "/.Radicale.props");
            if (sb.data && db.data)
                (void)copy_file_path(sb.data, db.data);
            ad_buf_free(&sb);
            ad_buf_free(&db);
        }
    } else {
        rc = DAV_ERR_INVALID;
    }
    free_split(ssegs, scopy);
    free_split(dsegs, dcopy);
    return rc;
}

/* Collection-level DAV properties that Radicale keeps in .Radicale.props:
 * PROPPATCH on collections routes these to libvdir so all readers agree. */
static bool vdir_coll_prop_key(const char *ns_uri, const char *local, const char **key_out) {
    if (strcmp(local, "displayname") == 0 && strcmp(ns_uri, DAV_NS) == 0) {
        *key_out = "displayname";
        return true;
    }
    if (strcmp(ns_uri, DAV_NS_CALDAV) == 0) {
        if (strcmp(local, "calendar-timezone") == 0) {
            *key_out = "calendar-timezone";
            return true;
        }
        if (strcmp(local, "calendar-color") == 0) {
            *key_out = "calendar-color";
            return true;
        }
        if (strcmp(local, "calendar-order") == 0) {
            *key_out = "calendar-order";
            return true;
        }
        if (strcmp(local, "calendar-description") == 0) {
            *key_out = "description";
            return true;
        }
        if (strcmp(local, "schedule-calendar-transp") == 0) {
            *key_out = "schedule-calendar-transp";
            return true;
        }
        if (strcmp(local, "schedule-default-calendar-URL") == 0) {
            *key_out = "schedule-default-calendar-URL";
            return true;
        }
    }
    return false;
}

static dav_err_t vdir_props_set(dav_store_t *s, const char *path, const char *qname,
                                const char *ns_uri, const char *local, const char *value) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    const char *key = NULL;
    if (vdir_coll_prop_key(ns_uri, local, &key)) {
        char **segs = NULL, *copy = NULL;
        int n = split_path(im, path, &segs, &copy);
        if (n == 0 || n == 1) {
            const char *coll = n == 1 ? segs[0] : "";
            int r = ad_vdir_set_collection_prop(im->vdir, im->uid, coll, key, value);
            free_split(segs, copy);
            return vdir_map_err(r);
        }
        free_split(segs, copy);
    }
    (void)qname;
    return fs_props_set(s, path, qname, ns_uri, local, value);
}

static dav_err_t vdir_collection_info(dav_store_t *s, const char *path,
                                      dav_collection_info_t *out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    dav_collection_info_init(out);
    char **segs = NULL, *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    const char *coll = NULL;
    if (n == 0)
        coll = "";
    else if (n == 1)
        coll = segs[0];
    else {
        free_split(segs, copy);
        out->tag = strdup("");
        return out->tag ? DAV_OK : DAV_ERR_NOMEM;
    }
    ad_vdir_prop_entry_t *entries = NULL;
    size_t nent = 0;
    int r = ad_vdir_collection_props(im->vdir, im->uid, coll, &entries, &nent);
    if (r != AD_VDIR_OK) {
        free_split(segs, copy);
        return vdir_map_err(r);
    }
    out->tag = strdup("");
    for (size_t i = 0; i < nent; i++) {
        const char *k = entries[i].key;
        /* Radicale namespaces its props keys (D:displayname,
         * C:calendar-timezone, ICAL:calendar-color); alldav writes
         * them flat. Normalize by stripping those prefixes so
         * foreign files surface the same live props. Unknown keys
         * still round-trip verbatim through the props store. */
        if ((k[0] == 'D' || k[0] == 'C') && k[1] == ':')
            k += 2;
        else if (strncmp(k, "ICAL:", 5) == 0)
            k += 5;
        const char *v = entries[i].value;
        if (strcmp(k, "tag") == 0 && entries[i].is_string) {
            free(out->tag);
            out->tag = strdup(v);
        } else if (strcmp(k, "displayname") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "D:displayname", DAV_NS, "displayname", strdup(v));
        } else if (strcmp(k, "calendar-timezone") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "C:calendar-timezone", DAV_NS_CALDAV, "calendar-timezone",
                          strdup(v));
        } else if (strcmp(k, "calendar-color") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "C:calendar-color", DAV_NS_CALDAV, "calendar-color",
                          strdup(v));
        } else if (strcmp(k, "calendar-order") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "C:calendar-order", DAV_NS_CALDAV, "calendar-order",
                          strdup(v));
        } else if (strcmp(k, "supported-calendar-component-set") == 0 && entries[i].is_string) {
            free(out->supported_components);
            out->supported_components = strdup(v);
        } else if (strcmp(k, "schedule-kind") == 0 && entries[i].is_string) {
            if (strcmp(v, "inbox") == 0)
                out->schedule_kind = 1;
            else if (strcmp(v, "outbox") == 0)
                out->schedule_kind = 2;
        } else if (strcmp(k, "schedule-calendar-transp") == 0 && entries[i].is_string) {
            const char *frag = strcmp(v, "transparent") == 0
                                   ? "<C:transparent xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>"
                                   : "<C:opaque xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>";
            dav_props_add(&out->props, "C:schedule-calendar-transp", DAV_NS_CALDAV,
                          "schedule-calendar-transp", strdup(frag));
        } else if (strcmp(k, "schedule-default-calendar-URL") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "C:schedule-default-calendar-URL", DAV_NS_CALDAV,
                          "schedule-default-calendar-URL", strdup(v));
        } else if (strcmp(k, "description") == 0 && entries[i].is_string) {
            dav_props_add(&out->props, "C:calendar-description", DAV_NS_CALDAV,
                          "calendar-description", strdup(v));
        }
    }
    if (!out->tag)
        out->tag = strdup("");
    ad_vdir_prop_entries_free(entries, nent);
    free_split(segs, copy);
    return out->tag ? DAV_OK : DAV_ERR_NOMEM;
}

static dav_err_t vdir_sync_token_current(dav_store_t *s, const char *path, char **token_out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    *token_out = NULL;
    char **segs = NULL, *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n != 1) {
        free_split(segs, copy);
        return n == 0 ? DAV_ERR_NOSUPP : DAV_ERR_INVALID;
    }
    int r = ad_vdir_current_token(im->vdir, im->uid, segs[0], token_out);
    free_split(segs, copy);
    return vdir_map_err(r);
}

static dav_err_t vdir_sync_since(dav_store_t *s, const char *path, const char *token, size_t limit,
                                 dav_sync_changes_t *out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    memset(out, 0, sizeof(*out));
    char **segs = NULL, *copy = NULL;
    int n = split_path(im, path, &segs, &copy);
    if (n != 1) {
        free_split(segs, copy);
        return n == 0 ? DAV_ERR_NOSUPP : DAV_ERR_INVALID;
    }
    ad_vdir_changes_t ch;
    int r = ad_vdir_sync_since(im->vdir, im->uid, segs[0], token, limit, &ch);
    free_split(segs, copy);
    if (r != AD_VDIR_OK)
        return vdir_map_err(r);
    out->items = calloc(ch.count ? ch.count : 1, sizeof(*out->items));
    if (!out->items) {
        ad_vdir_changes_free(&ch);
        return DAV_ERR_NOMEM;
    }
    for (size_t i = 0; i < ch.count; i++) {
        out->items[i].href = ch.items[i].href;
        out->items[i].etag = ch.items[i].etag;
        out->items[i].deleted = ch.items[i].deleted;
        ch.items[i].href = NULL;
        ch.items[i].etag = NULL;
    }
    out->count = ch.count;
    out->token = ch.token;
    ch.token = NULL;
    out->truncated = ch.truncated;
    ad_vdir_changes_free(&ch);
    return DAV_OK;
}

static dav_err_t vdir_owner_id(dav_store_t *s, char **out) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    *out = im->uid ? strdup(im->uid) : NULL;
    return *out ? DAV_OK : DAV_ERR_NOMEM;
}

/* Parse a local calendar-user address mailto:{uid}@localhost into
 * uid_out (segment-validated). Returns false for anything else. */
static bool parse_local_uid(const char *addr, char *uid_out, size_t uidcap) {
    if (!addr || strncasecmp(addr, "mailto:", 7) != 0)
        return false;
    const char *u = addr + 7;
    const char *at = strchr(u, '@');
    if (!at || strcmp(at, "@localhost") != 0)
        return false;
    size_t n = (size_t)(at - u);
    if (n == 0 || n >= uidcap || !ad_segment_valid(u, n))
        return false;
    memcpy(uid_out, u, n);
    uid_out[n] = '\0';
    return true;
}

/* Cross-principal scheduling delivery (RFC 6638 Sec. 4/5): resolve
 * mailto:{uid}@localhost to the sibling vdir store for uid on the
 * same backend root. Unknown principals (no collection-root dir)
 * do not resolve: scheduling to them reports 5.3/3.7 exactly as
 * remote addresses do. Opened siblings are cached (borrowed refs,
 * closed with this store); the cache is mutex-guarded because
 * h2o job workers deliver concurrently. */
static dav_store_t *vdir_sibling_for_address(dav_store_t *s, const char *cu_address) {
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (!im || !im->vdir_root || !im->uid)
        return NULL;
    char uid[256];
    if (!parse_local_uid(cu_address, uid, sizeof(uid)))
        return NULL;
    if (strcmp(uid, im->uid) == 0)
        return NULL; /* self: caller uses this store */
    pthread_mutex_lock(&im->siblings_mu);
    for (size_t i = 0; i < im->nsiblings; i++) {
        fs_impl_t *sim = (fs_impl_t *)im->siblings[i]->impl;
        if (sim && sim->uid && strcmp(sim->uid, uid) == 0) {
            dav_store_t *hit = im->siblings[i];
            pthread_mutex_unlock(&im->siblings_mu);
            return hit;
        }
    }
    /* Existence check before opening: dav_store_open_vdir would
       mkdir the principal dir, and an arbitrary mailto must not
       create phantom principals. */
    char udir[4096];
    int wn = snprintf(udir, sizeof(udir), "%s/collection-root/%s", im->vdir_root, uid);
    dav_store_t *sib = NULL;
    if (wn > 0 && (size_t)wn < sizeof(udir)) {
        struct stat st;
        if (stat(udir, &st) == 0 && S_ISDIR(st.st_mode)) {
            dav_err_t err = DAV_OK;
            sib = dav_store_open_vdir(im->vdir_root, uid, &err);
            if (sib && im->vdir)
                dav_store_set_journal_keep(sib, im->vdir->journal_keep);
        }
    }
    if (sib) {
        dav_store_t **ns = realloc(im->siblings, (im->nsiblings + 1) * sizeof(*ns));
        if (ns) {
            im->siblings = ns;
            im->siblings[im->nsiblings++] = sib;
        } else {
            dav_store_close(sib); /* cannot cache: report no transport */
            sib = NULL;
        }
    }
    pthread_mutex_unlock(&im->siblings_mu);
    return sib;
}

static const dav_store_ops_t vdir_fs_ops = {
    .stat = fs_stat,
    .list = fs_list,
    .read_all = fs_read_all,
    .open_read = fs_open_read,
    .write_new = vdir_write_new,
    .write_new_fd = vdir_write_new_fd,
    .mkcol = vdir_mkcol,
    .remove = vdir_remove,
    .move = vdir_move,
    .copy = vdir_copy,
    .props_get_all = fs_props_get_all,
    .props_set = vdir_props_set,
    .sync_token_current = vdir_sync_token_current,
    .sync_since = vdir_sync_since,
    .collection_info = vdir_collection_info,
    .mkcol_ex = vdir_mkcol_ex,
    .owner_id = vdir_owner_id,
    .sibling_for_address = vdir_sibling_for_address,
    .close = fs_close,
};

dav_store_t *dav_store_open_fs(const char *root, dav_err_t *err_out) {
    if (err_out)
        *err_out = DAV_OK;
    if (!root || !root[0]) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    if (mkdir_p_global(root) != 0) {
        if (err_out)
            *err_out = DAV_ERR_IO;
        return NULL;
    }
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        if (err_out)
            *err_out = DAV_ERR_IO;
        return NULL;
    }
    fs_impl_t *im = calloc(1, sizeof(*im));
    dav_store_t *s = calloc(1, sizeof(*s));
    if (!im || !s) {
        free(im);
        free(s);
        close(fd);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    pthread_mutex_init(&im->etag_mu, NULL);
    size_t rl = strlen(root);
    while (rl > 1 && root[rl - 1] == '/')
        rl--;
    im->root = strndup(root, rl);
    im->root_fd = fd;
    if (!im->root) {
        free(im);
        free(s);
        close(fd);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    s->ops = &fs_ops;
    s->impl = im;
    /* CalDAV on the plain store (typed collections + scheduling
     * collections via the collinfo sidecar); CardDAV and sync
     * tokens stay vdir-only (they need the libvdir journal). */
    s->caps = DAV_CAP_RANGES | DAV_CAP_DEAD_PROPS | DAV_CAP_CALDAV;
    {
        char lockdir[4296];
        int wn = snprintf(lockdir, sizeof(lockdir), "%s/.alldav.d", im->root);
        if (wn > 0 && (size_t)wn < sizeof(lockdir)) {
            s->locks = dav_lock_table_open(lockdir);
            if (s->locks)
                s->caps |= DAV_CAP_LOCKS;
        }
    }
    return s;
}

dav_store_t *dav_store_open_vdir(const char *root, const char *uid, dav_err_t *err_out) {
    if (err_out)
        *err_out = DAV_OK;
    if (!root || !uid || !ad_segment_valid(uid, strlen(uid))) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    ad_vdir_t *v = calloc(1, sizeof(*v));
    if (!v) {
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    if (ad_vdir_open(root, v) != AD_VDIR_OK) {
        free(v);
        if (err_out)
            *err_out = DAV_ERR_IO;
        return NULL;
    }
    /* DAV root = collection-root/{uid}; members are plain files there,
       collections are subdirectories. The Cal/Card REPORT engine (phase 2)
       uses libvdir directly for sync/history semantics. */
    char uroot[4096];
    int wn = snprintf(uroot, sizeof(uroot), "%s/collection-root/%s", root, uid);
    if (wn < 0 || (size_t)wn >= sizeof(uroot)) {
        ad_vdir_close(v);
        free(v);
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    if (mkdir_p_global(uroot) != 0) {
        ad_vdir_close(v);
        free(v);
        if (err_out)
            *err_out = DAV_ERR_IO;
        return NULL;
    }
    dav_store_t *s = dav_store_open_fs(uroot, err_out);
    if (!s) {
        ad_vdir_close(v);
        free(v);
        return NULL;
    }
    fs_impl_t *im = (fs_impl_t *)s->impl;
    im->is_vdir = true;
    im->uid = strdup(uid);
    im->vdir = v;
    im->vdir_root = strdup(root);
    pthread_mutex_init(&im->siblings_mu, NULL);
    s->ops = &vdir_fs_ops;
    s->caps |= DAV_CAP_SYNC_TOKENS | DAV_CAP_CALDAV | DAV_CAP_CARDDAV;
    /* principal-level .Radicale.props (displayname etc. may follow) */
    (void)ad_vdir_create_collection(v, uid, "", "", NULL);
    return s;
}

/* ---------------- combined fs+vdir routing store ----------------
 * Production-daemon multi-principal serving (DESIGN Sec. 3): one
 * store object fronts the plain fs tree (files, Nextcloud) and
 * per-principal vdir stores (CalDAV/CardDAV, Radicale layout).
 * The impl deliberately keeps the fs_impl_t layout (root/root_fd
 * first) so the Nextcloud layer's store-root read keeps working:
 * nc_store_root() is the FS root. Routing is by path shape:
 *
 *   {prefix}/{uid}/...    vdir store of uid, prefix+uid stripped
 *                         (canonical namespace, default
 *                         /principals; empty prefix = bare /{uid})
 *   /{uid}/...            legacy alias, same store
 *   /principals/{uid}/... legacy alias, same store
 *   /principals/users/{uid}/... same, Nextcloud spelling
 *   everything else       the fs store, unchanged
 *
 * Collision rule: the canonical prefix always routes to vdir
 * and can never shadow (or be shadowed by) an fs entry. Legacy
 * alias spellings route to vdir only where the fs tree carries
 * no entry at that exact path, so a real fs folder or file
 * named like a principal keeps serving from fs; the principal
 * stays reachable at its canonical path. In bare-prefix mode
 * there is no canonical alternative, so the bare shape keeps
 * its legacy principal-first meaning. A principal routes only
 * when its collection-root dir exists, so an unknown segment
 * never creates a phantom principal. Depth-1 listing of "/"
 * merges both backends at their canonical paths. Writes that
 * would land on fs under the canonical prefix (unknown-uid
 * fall-through) are refused with DAV_ERR_EXISTS, so no fs
 * entry can be planted in the reserved namespace only to be
 * shadowed when that principal is provisioned.
 * Cross-backend MOVE/COPY is refused with DAV_ERR_FORBIDDEN:
 * no single rename can span the trees.
 * Scheduling delivery resolves through the delegate vdir
 * stores' own sibling machinery. */

typedef struct {
    char *uid;
    dav_store_t *store;
} comb_principal_t;

typedef struct {
    /* fs_impl_t prefix: nc_store_root reads root/root_fd/is_vdir/
     * uid/vdir off this layout. is_vdir stays false (the combined
     * store is not itself a vdir store); uid/vdir stay NULL. */
    char *root;
    int root_fd;
    bool is_vdir;
    char *uid;
    ad_vdir_t *vdir;
    char *vdir_root;
    dav_store_t **siblings;
    size_t nsiblings;
    pthread_mutex_t siblings_mu_unused;
    /* combined routing state */
    dav_store_t *fs_store;
    comb_principal_t *principals;
    size_t nprincipals;
    uint64_t journal_keep;
    char *principal_prefix; /* normalized: "" = bare /{uid} shape,
                               else "/sec[/sec...]" no trailing slash */
    size_t principal_prefix_len;
    pthread_mutex_t mu;
} comb_impl_t;

/* Normalize a configured principal prefix into impl form:
 * "" for the bare shape, else "/sec[/sec...]" with no trailing
 * slash. Returns false on an invalid spelling. */
static bool comb_normalize_prefix(const char *prefix, char **out, size_t *outlen) {
    *out = NULL;
    *outlen = 0;
    if (!prefix)
        prefix = "/principals"; /* the production default shape */
    if (prefix[0] == '\0' || (prefix[0] == '/' && prefix[1] == '\0')) {
        *out = ad_xstrdup("");
        return *out != NULL;
    }
    if (prefix[0] != '/' || strlen(prefix) >= 1024)
        return false;
    size_t n = strlen(prefix);
    while (n > 1 && prefix[n - 1] == '/')
        n--;
    if (n <= 1)
        return false;
    /* every segment must be a plain segment (no dots, no empty) */
    for (size_t i = 1; i < n;) {
        const char *s = prefix + i;
        const char *e = memchr(s, '/', n - i);
        size_t sl = e ? (size_t)(e - s) : n - i;
        if (!ad_segment_valid(s, sl))
            return false;
        i += sl + 1;
    }
    *out = strndup(prefix, n);
    if (!*out)
        return false;
    *outlen = n;
    return true;
}

/* Does the fs delegate carry an entry at this exact path? */
static bool comb_fs_has(comb_impl_t *im, const char *path) {
    dav_meta_t m;
    dav_meta_init(&m);
    dav_store_t *fs = im->fs_store;
    bool r = fs && fs->ops->stat && fs->ops->stat(fs, path, &m) == DAV_OK;
    dav_meta_free(&m);
    return r;
}

/* Does a vdir principal directory exist for uid (segment-len
 * bounded, NUL-terminated ubuf)? */
static bool comb_principal_exists(comb_impl_t *im, const char *ubuf) {
    char udir[4096];
    int wn = snprintf(udir, sizeof(udir), "%s/collection-root/%s", im->vdir_root, ubuf);
    struct stat st;
    return wn >= 0 && (size_t)wn < sizeof(udir) && stat(udir, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Find (or lazily open) the vdir delegate for uid ubuf. Returns
 * the delegate store, or NULL with *err_out set on failure;
 * *found reports whether the principal exists at all. */
static dav_store_t *comb_principal_for(comb_impl_t *im, const char *ubuf, bool *found,
                                       dav_err_t *err_out) {
    *found = false;
    pthread_mutex_lock(&im->mu);
    for (size_t i = 0; i < im->nprincipals; i++) {
        if (strcmp(im->principals[i].uid, ubuf) == 0) {
            dav_store_t *st = im->principals[i].store;
            pthread_mutex_unlock(&im->mu);
            *found = true;
            return st;
        }
    }
    /* Existence check before opening: dav_store_open_vdir would
     * mkdir the principal dir, and a stray path segment must not
     * create phantom principals (the vdir_sibling_for_address
     * rule). Unknown names report not-found. */
    if (!comb_principal_exists(im, ubuf)) {
        pthread_mutex_unlock(&im->mu);
        return NULL;
    }
    dav_err_t oerr = DAV_OK;
    dav_store_t *ps = dav_store_open_vdir(im->vdir_root, ubuf, &oerr);
    if (ps && im->journal_keep > 0)
        dav_store_set_journal_keep(ps, im->journal_keep);
    if (!ps) {
        pthread_mutex_unlock(&im->mu);
        if (err_out)
            *err_out = oerr != DAV_OK ? oerr : DAV_ERR_IO;
        return NULL;
    }
    comb_principal_t *np = realloc(im->principals, (im->nprincipals + 1) * sizeof(*np));
    if (!np) {
        dav_store_close(ps);
        pthread_mutex_unlock(&im->mu);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    im->principals = np;
    im->principals[im->nprincipals].uid = ad_xstrdup(ubuf);
    if (!im->principals[im->nprincipals].uid) {
        dav_store_close(ps);
        pthread_mutex_unlock(&im->mu);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    im->principals[im->nprincipals].store = ps;
    im->nprincipals++;
    pthread_mutex_unlock(&im->mu);
    *found = true;
    return ps;
}

/* Copy the uid segment starting at p into ubuf (must hold 256
 * bytes). Returns the segment length, or 0 when there is no uid
 * segment at p; *rest_out points at the remainder ("/" at the
 * principal root). */
static size_t comb_uid_segment(const char *p, char *ubuf, const char **rest_out) {
    const char *e = strchr(p, '/');
    size_t n = e ? (size_t)(e - p) : strlen(p);
    /* remainder: the slash at e when present, else the
     * terminating NUL inside p (callers may measure the head
     * length as rest - path_start, so this must stay in-bounds) */
    *rest_out = e ? e : p + n;
    if (n == 0 || n >= 256 || !ad_segment_valid(p, n))
        return 0;
    memcpy(ubuf, p, n);
    ubuf[n] = '\0';
    return n;
}

/* Hand back the vdir delegate for ubuf with the delegate path
 * set to a stripped copy of rest. NULL means "fall through to
 * fs" when no principal matches; on allocation failure returns
 * NULL with *err_out set and *fatal true. */
static dav_store_t *comb_try_principal(comb_impl_t *im, const char *ubuf, const char *rest,
                                       const char **dpath, char **stripped_out, dav_err_t *err_out,
                                       bool *fatal) {
    *fatal = false;
    bool found = false;
    dav_store_t *st = comb_principal_for(im, ubuf, &found, err_out);
    if (!st) {
        if (!found && err_out && *err_out != DAV_OK)
            *fatal = true;
        return NULL;
    }
    /* rest is "" when the uid ended the path: the delegate
     * sees its root "/" */
    char *stripped = ad_xstrdup(rest[0] ? rest : "/");
    if (!stripped) {
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        *fatal = true;
        return NULL;
    }
    *stripped_out = stripped;
    *dpath = stripped;
    return st;
}

/* Parse the canonical prefix at the head of path. When path is
 * the prefix itself or sits under it, reports via *is_prefix
 * and fills uid/rest for "{prefix}/{uid}/..." (with the
 * Nextcloud "users/" infix accepted). */
static void comb_parse_prefix(comb_impl_t *im, const char *path, bool *is_prefix, char *ubuf,
                              const char **rest) {
    *is_prefix = false;
    ubuf[0] = '\0';
    *rest = NULL;
    size_t pl = im->principal_prefix_len;
    if (pl == 0)
        return;
    if (strncmp(path, im->principal_prefix, pl) != 0)
        return;
    char c = path[pl];
    if (c == '\0') {
        *is_prefix = true;
        return;
    }
    if (c != '/')
        return;
    *is_prefix = true;
    const char *p = path + pl + 1;
    if (strncmp(p, "users/", 6) == 0)
        p += 6;
    if (comb_uid_segment(p, ubuf, rest) == 0)
        *rest = NULL;
}

/* Parse a legacy alias shape ("/principals/{uid}", optional
 * "users/" infix, or bare "/{uid}") at the head of path.
 * Returns true when a uid segment was extracted. */
static bool comb_parse_legacy(comb_impl_t *im, const char *path, char *ubuf, const char **rest) {
    (void)im;
    const char *seg1 = path + 1;
    const char *seg1_end = strchr(seg1, '/');
    size_t n1 = seg1_end ? (size_t)(seg1_end - seg1) : strlen(seg1);
    if (n1 == strlen("principals") && seg1_end && strncmp(seg1, "principals", n1) == 0) {
        const char *p = seg1_end + 1;
        if (strncmp(p, "users/", 6) == 0)
            p += 6;
        return comb_uid_segment(p, ubuf, rest) != 0;
    }
    return comb_uid_segment(seg1, ubuf, rest) != 0;
}

/* Does path sit under the canonical principal prefix? This is
 * the one namespace routing alone cannot protect: an unknown
 * uid there falls through to fs, and an fs entry created there
 * would be silently shadowed the moment that principal is
 * provisioned (the canonical path always routes to vdir).
 * Bare alias spellings need no guard: without an fs head they
 * route to vdir, and with one they legitimately belong to fs. */
static bool comb_reserved_write(comb_impl_t *im, const char *path) {
    bool is_prefix = false;
    char ubuf[256];
    const char *rest = NULL;
    comb_parse_prefix(im, path, &is_prefix, ubuf, &rest);
    return is_prefix;
}

/* Write guard for fs-bound creation ops: refuse (DAV_ERR_EXISTS)
 * when path is inside a reserved principal namespace and the
 * route did not already hand it to a vdir delegate. */
static dav_err_t comb_write_guard(comb_impl_t *im, dav_store_t *d, const char *path) {
    if (d != im->fs_store)
        return DAV_OK;
    return comb_reserved_write(im, path) ? DAV_ERR_EXISTS : DAV_OK;
}

/* Resolve path to (delegate store, delegate path). Delegate path
 * is a malloc'd string only when a principal segment was
 * stripped; borrowed (path itself) for the fs store. Returns
 * NULL store with *err_out set on refusal. */
static dav_store_t *comb_route(comb_impl_t *im, const char *path, const char **dpath,
                               char **stripped_out, dav_err_t *err_out) {
    *stripped_out = NULL;
    *dpath = path;
    if (err_out)
        *err_out = DAV_OK;
    if (!path || path[0] != '/' || path[1] == '\0')
        return im->fs_store;
    char ubuf[256];
    const char *rest = NULL;
    /* 1. canonical prefix: always vdir when the principal
     * exists, never shadowed by fs data. */
    bool is_prefix = false;
    comb_parse_prefix(im, path, &is_prefix, ubuf, &rest);
    if (is_prefix) {
        if (!rest)
            return im->fs_store; /* the prefix root itself */
        bool fatal = false;
        dav_store_t *st = comb_try_principal(im, ubuf, rest, dpath, stripped_out, err_out, &fatal);
        if (st)
            return st;
        if (fatal)
            return NULL;
        return im->fs_store; /* unknown uid under the prefix */
    }
    /* 2. legacy aliases (bare /{uid}, /principals/{uid},
     * /principals/users/{uid}): an fs entry at the alias head
     * (/{uid} for the bare shape, /principals/{uid} or the
     * users spelling for the others) owns the whole subtree, so
     * files under a colliding fs directory keep serving from
     * fs. Otherwise an existing principal still routes to
     * vdir. In bare-prefix mode the bare shape itself is
     * canonical, so it keeps routing principal-first; only the
     * /principals alias spellings go through the fs-head check. */
    if (!comb_parse_legacy(im, path, ubuf, &rest))
        return im->fs_store;
    bool is_principals_alias = path[1] != '\0' && strncmp(path + 1, "principals/", 11) == 0;
    bool bare_canonical = im->principal_prefix_len == 0 && !is_principals_alias;
    if (!bare_canonical) {
        /* alias head path inside the request path */
        const char *after_uid = rest;
        char head[1400];
        size_t hl = (size_t)(after_uid - path);
        if (hl >= sizeof(head))
            return im->fs_store;
        memcpy(head, path, hl);
        head[hl] = '\0';
        if (comb_fs_has(im, head))
            return im->fs_store;
    }
    bool fatal = false;
    dav_store_t *st = comb_try_principal(im, ubuf, rest, dpath, stripped_out, err_out, &fatal);
    if (st)
        return st;
    if (fatal)
        return NULL;
    return im->fs_store;
}

/* True when path is exactly the canonical principal prefix
 * ("/principals" or "/principals/"): the synthetic container
 * collection synthesized below. Only meaningful with a
 * configured (non-bare) prefix. */
static bool comb_is_prefix_root(comb_impl_t *im, const char *path) {
    if (!path || im->principal_prefix_len == 0)
        return false;
    size_t pl = im->principal_prefix_len;
    if (strncmp(path, im->principal_prefix, pl) != 0)
        return false;
    return path[pl] == '\0' || (path[pl] == '/' && path[pl + 1] == '\0');
}

/* Synthetic meta for the prefix container itself: a plain
 * collection whose size/mtime track the collection-root dir. */
static dav_err_t comb_prefix_meta(comb_impl_t *im, const char *path, dav_meta_t *out) {
    dav_meta_init(out);
    out->path = ad_xstrdup(path);
    if (!out->path)
        return DAV_ERR_NOMEM;
    out->kind = DAV_RES_COLLECTION;
    out->content_type = ad_xstrdup("");
    out->etag = ad_xstrdup("\"\"");
    if (!out->content_type || !out->etag) {
        dav_meta_free(out);
        return DAV_ERR_NOMEM;
    }
    char croot[4096];
    int wn = snprintf(croot, sizeof(croot), "%s/collection-root", im->vdir_root);
    struct stat st;
    if (wn >= 0 && (size_t)wn < sizeof(croot) && stat(croot, &st) == 0) {
        out->size = (uint64_t)st.st_size;
        out->mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
        out->ctime_ns = ctime_from_statx(AT_FDCWD, croot, false);
#else
        out->ctime_ns = ctime_from_stat(&st);
#endif
    }
    return DAV_OK;
}

/* Listing of the prefix container: one collection entry per
 * provisioned principal (collection-root/{uid} dirs), at
 * canonical "{prefix}/{uid}" public paths. Direct stat/list on
 * those paths routes to the vdir delegates as usual; this
 * listing serves clients that walk the parent collection
 * (Apple's discovery probes /principals/ itself). */
static dav_err_t comb_prefix_list(comb_impl_t *im, dav_meta_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    char croot[4096];
    int wn = snprintf(croot, sizeof(croot), "%s/collection-root", im->vdir_root);
    if (wn < 0 || (size_t)wn >= sizeof(croot))
        return DAV_OK;
    DIR *dir = opendir(croot);
    if (!dir)
        return DAV_OK;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.' || !ad_segment_valid(nm, strlen(nm)))
            continue;
        char udir[4096];
        int uw = snprintf(udir, sizeof(udir), "%s/%s", croot, nm);
        struct stat st;
        if (uw < 0 || (size_t)uw >= sizeof(udir) || stat(udir, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        char want[1400];
        int ww;
        if (im->principal_prefix_len > 0)
            ww = snprintf(want, sizeof(want), "%s/%s", im->principal_prefix, nm);
        else
            ww = snprintf(want, sizeof(want), "/%s", nm);
        if (ww < 0 || (size_t)ww >= sizeof(want))
            continue;
        dav_meta_t m;
        dav_meta_init(&m);
        m.path = ad_xstrdup(want);
        m.kind = DAV_RES_COLLECTION;
        m.size = (uint64_t)st.st_size;
        m.mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
        m.ctime_ns = ctime_from_statx(AT_FDCWD, udir, false);
#else
        m.ctime_ns = ctime_from_stat(&st);
#endif
        m.etag = ad_xstrdup("\"\"");
        m.content_type = ad_xstrdup("");
        if (!m.path || !m.etag || !m.content_type) {
            dav_meta_free(&m);
            continue;
        }
        dav_meta_t *na = realloc(kids, (nk + 1) * sizeof(*na));
        if (!na) {
            dav_meta_free(&m);
            continue;
        }
        kids = na;
        kids[nk++] = m;
    }
    closedir(dir);
    for (size_t i = 1; i < nk; i++) {
        dav_meta_t tmp = kids[i];
        size_t j = i;
        while (j > 0 &&
               strcmp(kids[j - 1].path ? kids[j - 1].path : "", tmp.path ? tmp.path : "") > 0) {
            kids[j] = kids[j - 1];
            j--;
        }
        kids[j] = tmp;
    }
    *out = kids;
    *nout = nk;
    return DAV_OK;
}

static dav_err_t comb_stat(dav_store_t *s, const char *path, dav_meta_t *out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    if (comb_is_prefix_root(im, path)) {
        /* The container exists only when at least one principal
         * is provisioned (or the backend dir itself exists);
         * with no collection-root at all this stays a 404. */
        char croot[4096];
        int wn = snprintf(croot, sizeof(croot), "%s/collection-root", im->vdir_root);
        struct stat st;
        if (wn < 0 || (size_t)wn >= sizeof(croot) || stat(croot, &st) != 0)
            return DAV_ERR_NOTFOUND;
        return comb_prefix_meta(im, path, out);
    }
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? d->ops->stat(d, dp, out) : e;
    if (d && r == DAV_OK && strip) {
        free(out->path);
        out->path = ad_xstrdup(path);
        if (!out->path)
            r = DAV_ERR_NOMEM;
    }
    free(strip);
    return r;
}

static dav_err_t comb_list(dav_store_t *s, const char *path, dav_meta_t **out, size_t *nout) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    if (comb_is_prefix_root(im, path)) {
        char croot[4096];
        int wn = snprintf(croot, sizeof(croot), "%s/collection-root", im->vdir_root);
        struct stat st;
        if (wn < 0 || (size_t)wn >= sizeof(croot) || stat(croot, &st) != 0)
            return DAV_ERR_NOTFOUND;
        return comb_prefix_list(im, out, nout);
    }
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    if (!d) {
        free(strip);
        return e;
    }
    dav_err_t r = d->ops->list(d, dp, out, nout);
    if (r != DAV_OK) {
        free(strip);
        return r;
    }
    if (strip) {
        /* Re-root member paths under the public principal path:
         * delegate member paths are dp-relative (dp = the stripped
         * request path), so replace the dp prefix with the public
         * path instead of concatenating (which would duplicate
         * the collection segment). */
        size_t pl = strlen(path);
        while (pl > 1 && path[pl - 1] == '/')
            pl--;
        size_t dl = strlen(dp);
        while (dl > 1 && dp[dl - 1] == '/')
            dl--;
        for (size_t i = 0; i < *nout; i++) {
            const char *mp = (*out)[i].path ? (*out)[i].path : "";
            const char *suffix = mp;
            if (dl == 1)
                suffix = mp; /* delegate root: member path already /x */
            else if (strncmp(mp, dp, dl) == 0 && (mp[dl] == '/' || mp[dl] == '\0'))
                suffix = mp + dl;
            char *np = NULL;
            size_t need = pl + strlen(suffix) + 1;
            np = malloc(need + 1);
            if (!np) {
                for (size_t k = 0; k < *nout; k++)
                    dav_meta_free(&(*out)[k]);
                free(*out);
                *out = NULL;
                free(strip);
                return DAV_ERR_NOMEM;
            }
            if (strcmp(suffix, "/") == 0 || suffix[0] == '\0')
                snprintf(np, need + 1, "%.*s/", (int)pl, path);
            else
                snprintf(np, need + 1, "%.*s%s", (int)pl, path, suffix);
            free((*out)[i].path);
            (*out)[i].path = np;
        }
        free(strip);
        return r;
    }
    free(strip);
    if (path[0] == '/' && path[1] != '\0')
        return r;
    if (strcmp(path, "/") != 0)
        return r;
    /* Depth-1 at the combined root. With a configured canonical
     * prefix, principal homes live in a reserved namespace, not
     * in the files tree: hide the {prefix} container (real fs
     * entry or synthetic merge below) from listings so files
     * clients never offer CalDAV homes as file folders. Direct
     * stat/list on /{prefix}/{uid}/... still routes to the vdir
     * delegate. Bare-prefix mode has no container to hide and
     * keeps the merge below. */
    if (im->principal_prefix_len > 0) {
        dav_meta_t *kids = *out;
        size_t nk = *nout, w = 0;
        size_t pl = im->principal_prefix_len;
        for (size_t i = 0; i < nk; i++) {
            const char *mp = kids[i].path ? kids[i].path : "";
            bool hide =
                strncmp(mp, im->principal_prefix, pl) == 0 && (mp[pl] == '\0' || mp[pl] == '/');
            if (hide) {
                dav_meta_free(&kids[i]);
                continue;
            }
            if (w != i)
                kids[w] = kids[i];
            w++;
        }
        *nout = w;
        return r;
    }
    /* Bare-prefix mode: merge principal collections at their
     * canonical bare paths unless the fs tree carries a
     * same-named entry to shadow them. */
    char croot[4096];
    int wn = snprintf(croot, sizeof(croot), "%s/collection-root", im->vdir_root);
    if (wn < 0 || (size_t)wn >= sizeof(croot))
        return r;
    DIR *dir = opendir(croot);
    if (!dir)
        return r;
    struct dirent *de;
    dav_meta_t *kids = *out;
    size_t nk = *nout;
    while ((de = readdir(dir)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.' || !ad_segment_valid(nm, strlen(nm)))
            continue;
        /* Canonical child path for this principal. */
        char want[1280];
        if (im->principal_prefix_len > 0) {
            int ww = snprintf(want, sizeof(want), "%s/%s", im->principal_prefix, nm);
            if (ww < 0 || (size_t)ww >= sizeof(want))
                continue;
        } else {
            int ww = snprintf(want, sizeof(want), "/%s", nm);
            if (ww < 0 || (size_t)ww >= sizeof(want))
                continue;
        }
        bool have = false;
        for (size_t i = 0; i < nk; i++) {
            const char *mp = kids[i].path ? kids[i].path : "";
            if (strcmp(mp, want) == 0) {
                have = true;
                break;
            }
            if (im->principal_prefix_len == 0 && mp[0] == '/') {
                /* bare mode: an fs entry with this name owns the
                 * bare slot and suppresses the synthetic one */
                mp++;
                size_t ml = strcspn(mp, "/");
                if (ml == strlen(nm) && strncmp(mp, nm, ml) == 0) {
                    have = true;
                    break;
                }
            }
        }
        if (have)
            continue;
        char udir[4096];
        int uw = snprintf(udir, sizeof(udir), "%s/%s", croot, nm);
        struct stat st;
        if (uw < 0 || (size_t)uw >= sizeof(udir) || stat(udir, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        dav_meta_t m;
        dav_meta_init(&m);
        size_t need = strlen(want) + 2;
        m.path = malloc(need);
        if (!m.path)
            continue;
        snprintf(m.path, need, "%s", want);
        m.kind = DAV_RES_COLLECTION;
        m.size = (uint64_t)st.st_size;
        m.mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
#if defined(__linux__) && !defined(ALLDAV_NO_STATX)
        m.ctime_ns = ctime_from_statx(AT_FDCWD, udir, false);
#else
        m.ctime_ns = ctime_from_stat(&st);
#endif
        m.etag = ad_xstrdup("\"\"");
        m.content_type = ad_xstrdup("");
        dav_meta_t *na = realloc(kids, (nk + 1) * sizeof(*na));
        if (!na) {
            dav_meta_free(&m);
            continue;
        }
        kids = na;
        kids[nk++] = m;
    }
    closedir(dir);
    for (size_t i = 1; i < nk; i++) {
        dav_meta_t tmp = kids[i];
        size_t j = i;
        while (j > 0 &&
               strcmp(kids[j - 1].path ? kids[j - 1].path : "", tmp.path ? tmp.path : "") > 0) {
            kids[j] = kids[j - 1];
            j--;
        }
        kids[j] = tmp;
    }
    *out = kids;
    *nout = nk;
    return r;
}

static dav_err_t comb_read_all(dav_store_t *s, const char *path, ad_buf_t *out,
                               dav_meta_t *meta_out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = DAV_ERR_IO;
    if (d) {
        r = d->ops->read_all(d, dp, out, meta_out);
        if (r == DAV_OK && strip && meta_out) {
            free(meta_out->path);
            meta_out->path = ad_xstrdup(path);
            if (!meta_out->path)
                r = DAV_ERR_NOMEM;
        }
    } else {
        r = e;
    }
    free(strip);
    return r;
}

static int comb_open_read(dav_store_t *s, const char *path, int *fd_out, dav_meta_t *meta_out,
                          dav_err_t *err_out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_store_t *d = comb_route(im, path, &dp, &strip, err_out);
    if (!d) {
        free(strip);
        return -1;
    }
    int fd = d->ops->open_read(d, dp, fd_out, meta_out, err_out);
    if (fd >= 0 && strip && meta_out) {
        free(meta_out->path);
        meta_out->path = ad_xstrdup(path);
        if (!meta_out->path) {
            if (fd_out && *fd_out >= 0)
                close(*fd_out);
            fd = -1;
            if (err_out)
                *err_out = DAV_ERR_NOMEM;
        }
    }
    free(strip);
    return fd;
}

static dav_err_t comb_write_new(dav_store_t *s, const char *path, const char *data, size_t len,
                                dav_meta_t *meta_out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? comb_write_guard(im, d, path) : e;
    if (d && r == DAV_OK)
        r = d->ops->write_new(d, dp, data, len, meta_out);
    if (d && r == DAV_OK && strip && meta_out) {
        free(meta_out->path);
        meta_out->path = ad_xstrdup(path);
        if (!meta_out->path)
            r = DAV_ERR_NOMEM;
    }
    free(strip);
    return r;
}

static dav_err_t comb_write_new_fd(dav_store_t *s, const char *path, int fd, uint64_t len,
                                   dav_meta_t *meta_out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? comb_write_guard(im, d, path) : e;
    if (d && r == DAV_OK)
        r = d->ops->write_new_fd(d, dp, fd, len, meta_out);
    if (d && r == DAV_OK && strip && meta_out) {
        free(meta_out->path);
        meta_out->path = ad_xstrdup(path);
        if (!meta_out->path)
            r = DAV_ERR_NOMEM;
    }
    free(strip);
    return r;
}

static dav_err_t comb_mkcol(dav_store_t *s, const char *path) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? comb_write_guard(im, d, path) : e;
    if (d && r == DAV_OK)
        r = d->ops->mkcol(d, dp);
    free(strip);
    return r;
}

static dav_err_t comb_remove(dav_store_t *s, const char *path) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? d->ops->remove(d, dp) : e;
    free(strip);
    return r;
}

static dav_err_t comb_move(dav_store_t *s, const char *src, const char *dst, bool overwrite) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *sdp = NULL, *ddp = NULL;
    char *ss = NULL, *ds = NULL;
    dav_err_t e1 = DAV_OK, e2 = DAV_OK;
    dav_store_t *dsrc = comb_route(im, src, &sdp, &ss, &e1);
    dav_store_t *ddst = dsrc ? comb_route(im, dst, &ddp, &ds, &e2) : NULL;
    dav_err_t r = DAV_ERR_FORBIDDEN;
    if (dsrc && ddst && dsrc == ddst && dsrc->ops->move &&
        comb_write_guard(im, ddst, dst) == DAV_OK)
        r = dsrc->ops->move(dsrc, sdp, ddp, overwrite);
    free(ss);
    free(ds);
    return r;
}

static dav_err_t comb_copy(dav_store_t *s, const char *src, const char *dst, bool overwrite,
                           int depth) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *sdp = NULL, *ddp = NULL;
    char *ss = NULL, *ds = NULL;
    dav_err_t e1 = DAV_OK, e2 = DAV_OK;
    dav_store_t *dsrc = comb_route(im, src, &sdp, &ss, &e1);
    dav_store_t *ddst = dsrc ? comb_route(im, dst, &ddp, &ds, &e2) : NULL;
    dav_err_t r = DAV_ERR_FORBIDDEN;
    if (dsrc && ddst && dsrc == ddst && dsrc->ops->copy &&
        comb_write_guard(im, ddst, dst) == DAV_OK)
        r = dsrc->ops->copy(dsrc, sdp, ddp, overwrite, depth);
    free(ss);
    free(ds);
    return r;
}

static dav_err_t comb_props_get_all(dav_store_t *s, const char *path, dav_prop_list_t *out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? d->ops->props_get_all(d, dp, out) : e;
    free(strip);
    return r;
}

static dav_err_t comb_props_set(dav_store_t *s, const char *path, const char *qname,
                                const char *ns_uri, const char *local, const char *value) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? d->ops->props_set(d, dp, qname, ns_uri, local, value) : e;
    free(strip);
    return r;
}

static dav_err_t comb_sync_token_current(dav_store_t *s, const char *path, char **token_out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = DAV_ERR_FORBIDDEN;
    if (d && d->ops->sync_token_current)
        r = d->ops->sync_token_current(d, dp, token_out);
    free(strip);
    return r;
}

static dav_err_t comb_sync_since(dav_store_t *s, const char *path, const char *token, size_t limit,
                                 dav_sync_changes_t *out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = DAV_ERR_FORBIDDEN;
    if (d && d->ops->sync_since)
        r = d->ops->sync_since(d, dp, token, limit, out);
    free(strip);
    return r;
}

static dav_err_t comb_collection_info(dav_store_t *s, const char *path,
                                      dav_collection_info_t *out) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? d->ops->collection_info(d, dp, out) : e;
    free(strip);
    return r;
}

static dav_err_t comb_mkcol_ex(dav_store_t *s, const char *path, const char *tag,
                               const char *extra_json_pairs) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    dav_err_t r = d ? comb_write_guard(im, d, path) : e;
    if (d && r == DAV_OK)
        r = d->ops->mkcol_ex(d, dp, tag, extra_json_pairs);
    free(strip);
    return r;
}

static dav_err_t comb_owner_id(dav_store_t *s, char **out) {
    (void)s;
    (void)out;
    return DAV_ERR_NOTFOUND;
}

/* A path is a principal root when it routes to a vdir delegate
 * at that delegate's own root (delegate path "/"). The core
 * then synthesizes home-sets for the public path. */
static bool comb_is_principal_root(dav_store_t *s, const char *path) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *d = comb_route(im, path, &dp, &strip, &e);
    bool r = d && strip && strcmp(dp, "/") == 0;
    if (r) {
        dav_meta_t m;
        dav_meta_init(&m);
        r = d->ops->stat(d, dp, &m) == DAV_OK && m.kind == DAV_RES_COLLECTION;
        dav_meta_free(&m);
    }
    free(strip);
    return r;
}

/* Public principal path for uid in the canonical namespace, or
 * NULL when uid is not a valid segment or has no provisioned
 * vdir principal. Existence is checked on disk (no delegate is
 * opened here, so a stray authenticated name cannot provision a
 * phantom principal through discovery). */
static char *comb_principal_path_for(dav_store_t *s, const char *uid) {
    comb_impl_t *im = s ? (comb_impl_t *)s->impl : NULL;
    if (!im || !uid || !uid[0] || strlen(uid) >= 256 || !ad_segment_valid(uid, strlen(uid)))
        return NULL;
    if (!comb_principal_exists(im, uid))
        return NULL;
    char buf[1400];
    int wn;
    if (im->principal_prefix_len > 0)
        wn = snprintf(buf, sizeof(buf), "%s/%s", im->principal_prefix, uid);
    else
        wn = snprintf(buf, sizeof(buf), "/%s", uid);
    if (wn < 0 || (size_t)wn >= sizeof(buf))
        return NULL;
    return ad_xstrdup(buf);
}

static dav_store_t *comb_sibling_for_address(dav_store_t *s, const char *cu_address) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    char uid[256];
    if (!parse_local_uid(cu_address, uid, sizeof(uid)))
        return NULL;
    const char *dp = NULL;
    char *strip = NULL;
    dav_err_t e = DAV_OK;
    char upath[1400];
    if (im->principal_prefix_len > 0)
        snprintf(upath, sizeof(upath), "%s/%s", im->principal_prefix, uid);
    else
        snprintf(upath, sizeof(upath), "/%s", uid);
    dav_store_t *d = comb_route(im, upath, &dp, &strip, &e);
    /* The core files into the returned store with delegate-relative
     * paths (/inbox/...), so hand back the principal's own vdir
     * delegate (borrowed; owned by the routing cache), not the
     * wrapper. Unknown principals (no collection-root dir) do
     * not resolve. */
    dav_store_t *r = (d && strip) ? d : NULL;
    free(strip);
    return r;
}

static void comb_close(dav_store_t *s) {
    comb_impl_t *im = (comb_impl_t *)s->impl;
    if (!im)
        return;
    for (size_t i = 0; i < im->nprincipals; i++) {
        free(im->principals[i].uid);
        dav_store_close(im->principals[i].store);
    }
    free(im->principals);
    if (im->fs_store)
        dav_store_close(im->fs_store);
    pthread_mutex_destroy(&im->mu);
    close(im->root_fd);
    free(im->root);
    free(im->vdir_root);
    free(im->principal_prefix);
    free(im);
    free(s);
}

static const dav_store_ops_t comb_ops = {
    .stat = comb_stat,
    .list = comb_list,
    .read_all = comb_read_all,
    .open_read = comb_open_read,
    .write_new = comb_write_new,
    .write_new_fd = comb_write_new_fd,
    .mkcol = comb_mkcol,
    .remove = comb_remove,
    .move = comb_move,
    .copy = comb_copy,
    .props_get_all = comb_props_get_all,
    .props_set = comb_props_set,
    .sync_token_current = comb_sync_token_current,
    .sync_since = comb_sync_since,
    .collection_info = comb_collection_info,
    .mkcol_ex = comb_mkcol_ex,
    .owner_id = comb_owner_id,
    .is_principal_root = comb_is_principal_root,
    .principal_path_for = comb_principal_path_for,
    .sibling_for_address = comb_sibling_for_address,
    .close = comb_close,
};

dav_store_t *dav_store_open_combined(const char *fs_root, const char *vdir_root,
                                     const char *principal_prefix, dav_err_t *err_out) {
    if (err_out)
        *err_out = DAV_OK;
    if (!fs_root || !fs_root[0] || !vdir_root || !vdir_root[0]) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    char *norm_prefix = NULL;
    size_t norm_prefix_len = 0;
    if (!comb_normalize_prefix(principal_prefix, &norm_prefix, &norm_prefix_len)) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    dav_store_t *fs = dav_store_open_fs(fs_root, err_out);
    if (!fs) {
        free(norm_prefix);
        return NULL;
    }
    /* The fs delegate serves the user's files tree at the store
     * root, so its scheduling collections are virtual too
     * (backed under .alldav.d/scheduling; see
     * dav_store_set_sched_virtual): principal discovery on the
     * fs principal root must never create real inbox/outbox
     * folders in the user's files tree, and the Nextcloud
     * files surface must not present scheduling collections as
     * ordinary folders. Vdir delegates are unaffected (their
     * root is already a private principal home). */
    dav_store_set_sched_virtual(fs, true);
    comb_impl_t *im = calloc(1, sizeof(*im));
    dav_store_t *s = calloc(1, sizeof(*s));
    if (!im || !s) {
        dav_store_close(fs);
        free(norm_prefix);
        free(im);
        free(s);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    size_t rl = strlen(fs_root);
    while (rl > 1 && fs_root[rl - 1] == '/')
        rl--;
    im->root = strndup(fs_root, rl);
    fs_impl_t *fim = (fs_impl_t *)fs->impl;
    im->root_fd = fim ? fim->root_fd : -1;
    im->is_vdir = false;
    im->uid = NULL;
    im->vdir = NULL;
    size_t vl = strlen(vdir_root);
    while (vl > 1 && vdir_root[vl - 1] == '/')
        vl--;
    im->vdir_root = strndup(vdir_root, vl);
    im->fs_store = fs;
    im->principal_prefix = norm_prefix;
    im->principal_prefix_len = norm_prefix_len;
    if (!im->root || !im->vdir_root) {
        dav_store_close(s);
        dav_store_close(fs);
        free(im->root);
        free(im->vdir_root);
        free(norm_prefix);
        free(im);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    pthread_mutex_init(&im->mu, NULL);
    s->ops = &comb_ops;
    s->impl = im;
    /* Same capability union the delegates advertise between them:
     * ranges/dead-props/locks from fs, CalDAV from both, CardDAV
     * and sync tokens from vdir. Per-path caps still gate at the
     * delegate: an fs path asking for sync-collection is refused
     * by the fs delegate's own ops (NULL op). */
    s->caps = DAV_CAP_RANGES | DAV_CAP_DEAD_PROPS | DAV_CAP_LOCKS | DAV_CAP_SYNC_TOKENS |
              DAV_CAP_CALDAV | DAV_CAP_CARDDAV;
    /* locks stays NULL on the wrapper: each delegate owns its
     * lock table and fs_close frees it; the core treats a NULL
     * table as no locking (the fs delegate's own requests still
     * lock through it because core dispatch always goes through
     * whichever store object the adapter hands it - here the
     * wrapper, so lockingfs paths report no lock support rather
     * than double-owning the delegate table). */
    s->locks = NULL;
    return s;
}

void dav_store_close(dav_store_t *s) {
    if (s && s->ops && s->ops->close)
        s->ops->close(s);
}

void dav_store_set_journal_keep(dav_store_t *s, uint64_t keep_entries) {
    if (!s || !s->ops)
        return;
    if (s->ops == &comb_ops) {
        /* Combined store: remember the budget for principals
         * opened lazily later, and apply it to the ones already
         * open. */
        comb_impl_t *cim = (comb_impl_t *)s->impl;
        if (!cim)
            return;
        cim->journal_keep = keep_entries;
        pthread_mutex_lock(&cim->mu);
        for (size_t i = 0; i < cim->nprincipals; i++)
            dav_store_set_journal_keep(cim->principals[i].store, keep_entries);
        pthread_mutex_unlock(&cim->mu);
        return;
    }
    /* vdir stores only: the impl carries the ad_vdir_t. fs_impl_t
     * is shared; vdir mode sets `vdir` non-NULL (see open_vdir). */
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (im && im->vdir)
        ad_vdir_set_journal_keep(im->vdir, keep_entries);
}

void dav_store_set_sched_virtual(dav_store_t *s, bool on) {
    if (!s || !s->ops || s->ops == &comb_ops)
        return;
    fs_impl_t *im = (fs_impl_t *)s->impl;
    if (im && !im->is_vdir)
        im->sched_virtual = on;
}

void dav_store_set_quota(dav_store_t *s, uint64_t quota_bytes) {
    if (!s)
        return;
    atomic_store_explicit(&s->quota_bytes, quota_bytes, memory_order_relaxed);
}

uint64_t dav_store_quota(const dav_store_t *s) {
    if (!s)
        return 0;
    return atomic_load_explicit(&s->quota_bytes, memory_order_relaxed);
}

void dav_store_set_search_config(dav_store_t *s, const dav_search_config_t *cfg) {
    if (!s || !cfg)
        return;
    s->search_cfg = *cfg;
}

const char *dav_store_root(const dav_store_t *s) {
    if (!s || !s->impl || !s->ops)
        return NULL;
    if (s->ops == &fs_ops || s->ops == &vdir_fs_ops) {
        const fs_impl_t *im = (const fs_impl_t *)s->impl;
        return im->is_vdir ? NULL : im->root;
    }
    if (s->ops == &comb_ops) {
        const comb_impl_t *im = (const comb_impl_t *)s->impl;
        return im->fs_store ? dav_store_root(im->fs_store) : NULL;
    }
    return NULL;
}

/* ---------------- per-user fs multi-root registry ----------------
 * Plain-files counterpart of the combined store's vdir principal
 * cache: one lazily opened fs delegate per principal at
 * {parent}/{uid}. This is a registry, not a dispatchable store:
 * adapters resolve the delegate for the authenticated principal
 * (post-authentication only) and hand it to core directly, so
 * delegate paths are request paths unchanged and hrefs never
 * carry a uid. A delegate's openat(O_NOFOLLOW) walk is confined
 * beneath its own root fd, so isolation holds at the storage
 * layer even if adapter routing misbehaves. Directories are
 * auto-provisioned on first use (dav_store_open_fs mkdirs);
 * the uid must pass ad_segment_valid (the same gate vdir
 * applies) plus the 255-char bound comb_uid_segment enforces
 * for URL segments, and is otherwise refused outright: no
 * mapping file, no flattening. Delegates get virtual
 * scheduling collections (a user folder named inbox/outbox can
 * never collide) but stay owner-less: single_owner drives
 * quota only, never owner_id address synthesis. */
typedef struct {
    char *uid;
    dav_store_t *store;
} fsm_user_t;

struct dav_fs_multi {
    char *parent; /* absolute, no trailing slash */
    fsm_user_t *users;
    size_t nusers;
    uint64_t quota_bytes;           /* applied to delegates at open; 0 = unlimited */
    dav_search_config_t search_cfg; /* applied to delegates at open */
    bool search_cfg_set;
    pthread_mutex_t mu;
};

/* The uid is usable as a single directory name iff it is a
 * valid segment of bounded length (mirrors comb_uid_segment). */
static bool fsm_uid_valid(const char *uid) {
    if (!uid || !uid[0])
        return false;
    size_t n = strlen(uid);
    return n < 256 && ad_segment_valid(uid, n);
}

dav_fs_multi_t *dav_fs_multi_open(const char *parent, dav_err_t *err_out) {
    if (err_out)
        *err_out = DAV_OK;
    if (!parent || !parent[0]) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    if (mkdir_p_global(parent) != 0) {
        if (err_out)
            *err_out = DAV_ERR_IO;
        return NULL;
    }
    dav_fs_multi_t *m = calloc(1, sizeof(*m));
    if (!m) {
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    size_t rl = strlen(parent);
    while (rl > 1 && parent[rl - 1] == '/')
        rl--;
    m->parent = strndup(parent, rl);
    if (!m->parent) {
        free(m);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    pthread_mutex_init(&m->mu, NULL);
    return m;
}

dav_store_t *dav_fs_multi_for_user(dav_fs_multi_t *m, const char *uid, dav_err_t *err_out) {
    if (err_out)
        *err_out = DAV_OK;
    if (!m || !fsm_uid_valid(uid)) {
        if (err_out)
            *err_out = DAV_ERR_INVALID;
        return NULL;
    }
    pthread_mutex_lock(&m->mu);
    for (size_t i = 0; i < m->nusers; i++) {
        if (strcmp(m->users[i].uid, uid) == 0) {
            dav_store_t *st = m->users[i].store;
            pthread_mutex_unlock(&m->mu);
            return st;
        }
    }
    char uroot[4096];
    int wn = snprintf(uroot, sizeof(uroot), "%s/%s", m->parent, uid);
    dav_store_t *ps = NULL;
    dav_err_t oerr = DAV_OK;
    if (wn >= 0 && (size_t)wn < sizeof(uroot))
        ps = dav_store_open_fs(uroot, &oerr);
    if (!ps) {
        pthread_mutex_unlock(&m->mu);
        if (err_out)
            *err_out = oerr != DAV_OK ? oerr : DAV_ERR_IO;
        return NULL;
    }
    fs_impl_t *im = (fs_impl_t *)ps->impl;
    if (im) {
        im->single_owner = true;
        im->files_only = true;
        /* Virtual scheduling per user (see dav_store_set_sched_virtual):
         * /inbox and /outbox resolve under this tree's
         * .alldav.d/scheduling, never as user folders. */
        im->sched_virtual = true;
    }
    if (m->quota_bytes > 0)
        dav_store_set_quota(ps, m->quota_bytes);
    if (m->search_cfg_set)
        dav_store_set_search_config(ps, &m->search_cfg);
    fsm_user_t *np = realloc(m->users, (m->nusers + 1) * sizeof(*np));
    if (!np) {
        dav_store_close(ps);
        pthread_mutex_unlock(&m->mu);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    m->users = np;
    m->users[m->nusers].uid = ad_xstrdup(uid);
    if (!m->users[m->nusers].uid) {
        dav_store_close(ps);
        pthread_mutex_unlock(&m->mu);
        if (err_out)
            *err_out = DAV_ERR_NOMEM;
        return NULL;
    }
    m->users[m->nusers].store = ps;
    m->nusers++;
    pthread_mutex_unlock(&m->mu);
    return ps;
}

void dav_fs_multi_set_quota(dav_fs_multi_t *m, uint64_t quota_bytes) {
    if (!m)
        return;
    pthread_mutex_lock(&m->mu);
    m->quota_bytes = quota_bytes;
    for (size_t i = 0; i < m->nusers; i++)
        dav_store_set_quota(m->users[i].store, quota_bytes);
    pthread_mutex_unlock(&m->mu);
}

void dav_fs_multi_set_search_config(dav_fs_multi_t *m, const dav_search_config_t *cfg) {
    if (!m || !cfg)
        return;
    pthread_mutex_lock(&m->mu);
    m->search_cfg = *cfg;
    m->search_cfg_set = true;
    for (size_t i = 0; i < m->nusers; i++)
        dav_store_set_search_config(m->users[i].store, cfg);
    pthread_mutex_unlock(&m->mu);
}

void dav_fs_multi_close(dav_fs_multi_t *m) {
    if (!m)
        return;
    for (size_t i = 0; i < m->nusers; i++) {
        free(m->users[i].uid);
        dav_store_close(m->users[i].store);
    }
    free(m->users);
    pthread_mutex_destroy(&m->mu);
    free(m->parent);
    free(m);
}
