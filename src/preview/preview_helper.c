/* alldavd-preview: one-shot image-thumbnail decode helper.
 *
 * Protocol (two pipes dup2'd by the parent: reads arrive on
 * fd 3, replies leave on fd 4):
 *   parent -> helper: header line "ALLDAV-PV1 <w> <h> <mode>
 *                     <max_pixels> <in_len> [kind]\n", then:
 *                     kind 0/absent (image): in_len bytes of
 *                     source image on fd 3, then pipe close.
 *                     kind 1 (video): nothing more on fd 3; the
 *                     source video is the open (seekable) file
 *                     on fd 5 and in_len is its full size. The
 *                     helper hands ffmpeg a /dev/fd/5 path (the
 *                     mov demuxer needs a seekable input for
 *                     moov-at-end files) and reads one PPM frame
 *                     back (Sec. 5.1 video shape: the decoder is
 *                     always a child process, here nested one
 *                     level deeper).
 *   helper -> parent: one status byte ('O' ok, 'U' unsupported
 *                     format, 'E' decode error) followed on 'O'
 *                     by JPEG bytes until EOF; helper exits 0.
 * mode: 0 = fit within box (preserve aspect), 1 = cover-crop to
 * box, 2 = stretch to exact box.
 * argv[1] (video kind only): ffmpeg executable path; empty or
 * absent selects the compiled-in default.
 *
 * The daemon never links codec libraries; every decode of
 * attacker-controlled bytes happens here, after fd hygiene and
 * rlimits are applied (docs/thumbnails-design.md Sec. 5.1). The
 * parent validates the returned JPEG before caching/serving.
 *
 * Build-time probes gate each codec (ALLDAV_HAVE_LIBJPEG,
 * ALLDAV_HAVE_LIBPNG, ALLDAV_HAVE_LIBWEBP, ALLDAV_HAVE_LIBHEIF);
 * a format without a probed codec answers 'U'. Video posters
 * need no link-time codec: they are gated at runtime on the
 * ffmpeg executable existing, and answer 'U' when it does not.
 * The helper always builds.
 */
#define _GNU_SOURCE 1
#define _DEFAULT_SOURCE 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifdef ALLDAV_HAVE_LIBJPEG
#include <jpeglib.h>
#endif
#ifdef ALLDAV_HAVE_LIBPNG
#include <png.h>
#endif
#ifdef ALLDAV_HAVE_LIBWEBP
#include <webp/decode.h>
#endif
#ifdef ALLDAV_HAVE_LIBWEBPDEMUX
#include <webp/demux.h>
#endif
#ifdef ALLDAV_HAVE_LIBHEIF
/* Umbrella header location varies: Linux ships <heif/heif.h>,
 * the FreeBSD port ships <libheif/heif.h>. */
#if defined(__has_include)
#if __has_include(<heif/heif.h>)
#include <heif/heif.h>
#elif __has_include(<libheif/heif.h>)
#include <libheif/heif.h>
#endif
#else
#include <heif/heif.h>
#endif
#endif

#define PV_FD 3     /* input pipe read end (protocol documented above) */
#define PV_OUT_FD 4 /* output pipe write end */
#define PV_SRC_FD 5 /* video kind: open source file handed over by the parent */
#define PV_MAX_INPUT_HARD ((unsigned long long)256 * 1024 * 1024)
#define PV_MAX_VIDEO_HARD ((unsigned long long)16 * 1024 * 1024 * 1024ULL)
#define PV_MAX_OUTPUT_HARD ((size_t)32 * 1024 * 1024)
#define PV_JPEG_QUALITY 85
#define PV_DEFAULT_FFMPEG "/usr/local/bin/ffmpeg"

/* Out-of-memory jump buffer for the libjpeg error manager. */
#ifdef ALLDAV_HAVE_LIBJPEG
typedef struct {
    struct jpeg_error_mgr pub;
    jmp_buf jb;
} pv_jpeg_err_t;

static void pv_jpeg_error_exit(j_common_ptr cinfo) {
    pv_jpeg_err_t *e = (pv_jpeg_err_t *)cinfo->err;
    longjmp(e->jb, 1);
}
#endif

typedef struct {
    unsigned char *rgb; /* w*h*3, rows top-down */
    uint32_t w;
    uint32_t h;
} pv_image_t;

/* ---------------------------------------------------------------- */
/* small IO over fd 3                                               */
/* ---------------------------------------------------------------- */

static int pv_write_all(const void *buf, size_t len) {
    const unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = write(PV_OUT_FD, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int pv_read_all(void *buf, size_t len) {
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = read(PV_FD, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/* Read one header line (no embedded NULs) into buf. */
static int pv_read_line(char *buf, size_t cap) {
    size_t n = 0;
    while (n + 1 < cap) {
        char c;
        ssize_t r = read(PV_FD, &c, 1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        buf[n++] = c;
        if (c == '\n')
            break;
    }
    buf[n] = '\0';
    return (int)n;
}

static int pv_reply_one(char status, const unsigned char *data, size_t len) {
    struct timespec ts = {0, 0};
    (void)ts;
    if (pv_write_all(&status, 1) != 0)
        return -1;
    if (status == 'O' && len > 0)
        return pv_write_all(data, len);
    return 0;
}

/* ---------------------------------------------------------------- */
/* hardening (applied before any codec sees untrusted bytes)        */
/* ---------------------------------------------------------------- */

static void pv_close_extra_fds(void) {
    /* Prefer /proc/self/fd on Linux; fall back to a bounded scan. */
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        int dfd = dirfd(d);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.')
                continue;
            long fd = strtol(de->d_name, NULL, 10);
            /* fds 3/4 are the protocol pipes; fd 5 is the video
             * source file (kind 1) and must survive until the
             * ffmpeg pump hands it over */
            if (fd > PV_SRC_FD && fd != dfd)
                close((int)fd);
        }
        closedir(d);
        return;
    }
    long maxfds = sysconf(_SC_OPEN_MAX);
    if (maxfds > 65536)
        maxfds = 65536;
    for (long fd = PV_SRC_FD + 1; fd < maxfds; fd++)
        close((int)fd);
}

/* Sanitizer-runtime presence probes (weak symbols: resolve
 * to NULL when the runtime is not linked). Only the address
 * is compared, never called. */
extern void __asan_region_is_poisoned(void) __attribute__((weak));
extern void __tsan_acquire(void) __attribute__((weak));

static bool pv_sanitizer_linked(void) {
    return __asan_region_is_poisoned != NULL || __tsan_acquire != NULL;
}

static void pv_harden(void) {
    struct rlimit rl;
    /* CPU seconds: decode work is short; the parent timeout is
     * the real bound, this is the backstop. */
    rl.rlim_cur = 20;
    rl.rlim_max = 20;
    (void)setrlimit(RLIMIT_CPU, &rl);
    /* Address space: 1 GiB soft covers a 100 MP RGB decode
     * (300 MiB) plus still-codec working set with headroom.
     * The hard ceiling is 8 GiB so the video arm can raise
     * the soft limit for ffmpeg (HEVC reservations exceed
     * 1 GiB; see pv_decode_video). Skipped when a sanitizer
     * runtime is linked: ASan/TSan reserve multi-terabyte
     * shadow mappings at startup, so any cap here makes
     * their allocator fail with ENOMEM before the first
     * decode (test builds only; production never links a
     * sanitizer runtime). Detected via weak symbols - the
     * __SANITIZE_* macros are not defined by every vendor
     * clang (FreeBSD base clang 19 defines neither). */
    if (!pv_sanitizer_linked()) {
        rl.rlim_cur = (rlim_t)1024 * 1024 * 1024;
        rl.rlim_max = (rlim_t)8 * 1024 * 1024 * 1024;
        (void)setrlimit(RLIMIT_AS, &rl);
    }
    /* No file writes of any size: a rogue codec writing a temp
     * file dies on SIGXFSZ instead of persisting anything. The
     * limit is nonzero because some kernels apply RLIMIT_FSIZE
     * to pipes as well (the protocol channel itself); 1 MiB
     * bounds file writes without ever tripping the protocol.
     * The hard ceiling is the video input cap so the spool
     * fallback in pv_decode_video can raise the soft limit
     * for its temp copy (hard limits cannot be raised later). */
    rl.rlim_cur = (rlim_t)1024 * 1024;
    rl.rlim_max = (rlim_t)16 * 1024 * 1024 * 1024;
    (void)setrlimit(RLIMIT_FSIZE, &rl);
    /* A handful of fds (the protocol socket plus stdio). */
    rl.rlim_cur = 64;
    rl.rlim_max = 64;
    (void)setrlimit(RLIMIT_NOFILE, &rl);
    /* Core dumps off: the address space must not reach disk. */
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
    (void)alarm(30);
    (void)signal(SIGPIPE, SIG_IGN);
}

/* ---------------------------------------------------------------- */
/* decoders: bytes -> RGB888                                        */
/* ---------------------------------------------------------------- */

static int pv_pixels_ok(uint32_t w, uint32_t h, uint64_t max_pixels) {
    if (w == 0 || h == 0)
        return 0;
    __uint128_t px = (__uint128_t)w * h;
    return px <= max_pixels;
}

/* ---------------------------------------------------------------- */
/* EXIF orientation (values 1-8): the decoders above never rotate, */
/* so the orientation tag is applied to the decoded pixels here.  */
/* HEIF/AVIF is exempt: libheif applies the irot transformation   */
/* itself by default. Malformed metadata falls back to 1.         */
/* ---------------------------------------------------------------- */

static uint16_t pv_rd16(const unsigned char *p, bool le) {
    return le ? (uint16_t)(p[0] | (p[1] << 8)) : (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t pv_rd32(const unsigned char *p, bool le) {
    if (le)
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Orientation (tag 0x0112) from a TIFF stream; 1 when absent or
 * malformed. Every offset is checked against len before use. */
static int pv_tiff_orientation(const unsigned char *t, size_t len) {
    if (!t || len < 8)
        return 1;
    bool le;
    if (t[0] == 'I' && t[1] == 'I' && t[2] == 42 && t[3] == 0)
        le = true;
    else if (t[0] == 'M' && t[1] == 'M' && t[2] == 0 && t[3] == 42)
        le = false;
    else
        return 1;
    uint32_t ifd = pv_rd32(t + 4, le);
    if (ifd > len || len - ifd < 2)
        return 1;
    uint32_t count = pv_rd16(t + ifd, le);
    size_t avail = (len - ifd - 2) / 12;
    if (count > avail)
        count = (uint32_t)avail;
    for (uint32_t i = 0; i < count; i++) {
        const unsigned char *e = t + ifd + 2 + (size_t)i * 12;
        if (pv_rd16(e, le) != 0x0112)
            continue;
        uint16_t type = pv_rd16(e + 2, le);
        uint32_t cnt = pv_rd32(e + 4, le);
        if (cnt == 0)
            return 1;
        uint32_t v;
        if (type == 3)
            v = pv_rd16(e + 8, le);
        else if (type == 4)
            v = pv_rd32(e + 8, le);
        else
            return 1;
        return (v >= 1 && v <= 8) ? (int)v : 1;
    }
    return 1;
}

/* JPEG: first APP1 segment carrying "Exif\0\0". */
static int pv_jpeg_orientation(const unsigned char *in, size_t len) {
    size_t pos = 2; /* SOI already sniffed by the dispatcher */
    while (pos + 4 <= len) {
        if (in[pos] != 0xff)
            return 1;
        unsigned char marker = in[pos + 1];
        if (marker == 0xda || marker == 0xd9)
            return 1; /* SOS begins (EXIF stands before it) or EOI */
        if (marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
            pos += 2; /* standalone markers carry no length */
            continue;
        }
        uint32_t seglen = ((uint32_t)in[pos + 2] << 8) | in[pos + 3];
        if (seglen < 2 || pos + 2 + (size_t)seglen > len)
            return 1;
        if (marker == 0xe1 && seglen >= 8 && memcmp(in + pos + 4, "Exif\0\0", 6) == 0)
            return pv_tiff_orientation(in + pos + 10, seglen - 8);
        pos += 2 + seglen;
    }
    return 1;
}

/* PNG: the eXIf chunk holds a raw TIFF stream. */
static int pv_png_orientation(const unsigned char *in, size_t len) {
    size_t pos = 8; /* signature already sniffed */
    while (pos + 8 <= len) {
        uint32_t clen = pv_rd32(in + pos, false);
        if (clen > len || pos + 12 + (size_t)clen > len)
            return 1;
        if (memcmp(in + pos + 4, "eXIf", 4) == 0)
            return pv_tiff_orientation(in + pos + 8, clen);
        pos += 12 + clen;
    }
    return 1;
}

/* WebP: the EXIF chunk holds a TIFF stream (a leading
 * "Exif\0\0" is tolerated by trying the parser past it). */
static int pv_webp_orientation(const unsigned char *in, size_t len) {
    size_t pos = 12; /* RIFF/WEBP already sniffed */
    while (pos + 8 <= len) {
        uint32_t clen = pv_rd32(in + pos + 4, true);
        if (memcmp(in + pos, "EXIF", 4) == 0) {
            size_t avail = len - (pos + 8);
            if (clen > avail)
                clen = (uint32_t)avail;
            const unsigned char *t = in + pos + 8;
            if (clen >= 6 && memcmp(t, "Exif\0\0", 6) == 0)
                return pv_tiff_orientation(t + 6, clen - 6);
            return pv_tiff_orientation(t, clen);
        }
        if (clen > len || pos + 8 + (size_t)clen > len)
            return 1;
        pos += 8 + clen + (clen & 1u);
    }
    return 1;
}

/* Container dispatch mirroring pv_decode_any's sniffing. */
static int pv_image_orientation(const unsigned char *in, size_t len) {
    if (len >= 3 && in[0] == 0xff && in[1] == 0xd8 && in[2] == 0xff)
        return pv_jpeg_orientation(in, len);
    if (len >= 8 && in[0] == 0x89 && memcmp(in + 1, "PNG\r\n\x1a\n", 7) == 0)
        return pv_png_orientation(in, len);
    if (len >= 12 && memcmp(in, "RIFF", 4) == 0 && memcmp(in + 8, "WEBP", 4) == 0)
        return pv_webp_orientation(in, len);
    return 1; /* HEIF/AVIF: libheif applies irot; unknown: none */
}

/* Remap decoded pixels to display orientation. o==1 (or junk)
 * is a no-op; 5-8 swap dimensions. Returns 0 ok, -1 on OOM. */
static int pv_apply_orientation(pv_image_t *img, int o) {
    if (o <= 1 || o > 8 || !img->rgb)
        return 0;
    uint32_t w = img->w, h = img->h;
    if (w == 0 || h == 0)
        return 0;
    bool swap = o >= 5;
    uint32_t dw = swap ? h : w, dh = swap ? w : h;
    unsigned char *dst = malloc((size_t)dw * dh * 3u);
    if (!dst)
        return -1;
    for (uint32_t y = 0; y < dh; y++) {
        for (uint32_t x = 0; x < dw; x++) {
            uint32_t sx, sy;
            switch (o) {
            case 2:
                sx = w - 1 - x;
                sy = y;
                break;
            case 3:
                sx = w - 1 - x;
                sy = h - 1 - y;
                break;
            case 4:
                sx = x;
                sy = h - 1 - y;
                break;
            case 5:
                sx = y;
                sy = x;
                break;
            case 6:
                sx = y;
                sy = h - 1 - x;
                break;
            case 7:
                sx = w - 1 - y;
                sy = h - 1 - x;
                break;
            default:
                sx = w - 1 - y;
                sy = x;
                break; /* 8 */
            }
            const unsigned char *s = img->rgb + ((size_t)sy * w + sx) * 3u;
            unsigned char *d = dst + ((size_t)y * dw + x) * 3u;
            d[0] = s[0];
            d[1] = s[1];
            d[2] = s[2];
        }
    }
    free(img->rgb);
    img->rgb = dst;
    img->w = dw;
    img->h = dh;
    return 0;
}

#ifdef ALLDAV_HAVE_LIBJPEG
static int pv_decode_jpeg(const unsigned char *in, size_t len, uint64_t max_pixels,
                          pv_image_t *out) {
    struct jpeg_decompress_struct cinfo;
    pv_jpeg_err_t jerr;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = pv_jpeg_error_exit;
    if (setjmp(jerr.jb)) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, in, (unsigned long)len);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    if (!pv_pixels_ok(cinfo.image_width, cinfo.image_height, max_pixels)) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    cinfo.out_color_space = JCS_RGB;
    cinfo.do_fancy_upsampling = FALSE;
    if (!jpeg_start_decompress(&cinfo)) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    out->w = cinfo.output_width;
    out->h = cinfo.output_height;
    if (cinfo.output_components != 3) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    out->rgb = malloc((size_t)out->w * out->h * 3u);
    if (!out->rgb) {
        jpeg_destroy_decompress(&cinfo);
        return -1;
    }
    while (cinfo.output_scanline < cinfo.output_height) {
        unsigned char *row = out->rgb + (size_t)cinfo.output_scanline * out->w * 3u;
        if (jpeg_read_scanlines(&cinfo, &row, 1) != 1)
            break;
    }
    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    return 0;
}
#endif

#ifdef ALLDAV_HAVE_LIBPNG
typedef struct {
    const unsigned char *data;
    size_t len;
    size_t pos;
} pv_png_src_t;

static void pv_png_read(png_structp png, png_bytep out, png_size_t count) {
    pv_png_src_t *s = (pv_png_src_t *)png_get_io_ptr(png);
    if (s->pos + count > s->len)
        png_error(png, "unexpected EOF");
    memcpy(out, s->data + s->pos, count);
    s->pos += count;
}

static int pv_decode_png(const unsigned char *in, size_t len, uint64_t max_pixels,
                         pv_image_t *out) {
    if (len < 8 || png_sig_cmp((png_bytep)in, 0, 8) != 0)
        return -1;
    png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png)
        return -1;
    png_infop info = png_create_info_struct(png);
    if (!info) {
        png_destroy_read_struct(&png, NULL, NULL);
        return -1;
    }
    pv_png_src_t src = {in, len, 0};
    if (setjmp(png_jmpbuf(png))) {
        png_destroy_read_struct(&png, &info, NULL);
        return -1;
    }
    png_set_read_fn(png, &src, pv_png_read);
    png_set_sig_bytes(png, 0);
    png_read_info(png, info);
    uint32_t w = 0, h = 0;
    png_get_IHDR(png, info, &w, &h, NULL, NULL, NULL, NULL, NULL);
    if (!pv_pixels_ok(w, h, max_pixels)) {
        png_destroy_read_struct(&png, &info, NULL);
        return -1;
    }
    /* Normalize to 8-bit RGB (alpha composited later by the
     * resampler's source handling: png_set_background needs an
     * initialized background; strip alpha onto white directly). */
    if (png_get_color_type(png, info) == PNG_COLOR_TYPE_PALETTE)
        png_set_palette_to_rgb(png);
    if (png_get_color_type(png, info) == PNG_COLOR_TYPE_GRAY && png_get_bit_depth(png, info) < 8)
        png_set_expand_gray_1_2_4_to_8(png);
    if (png_get_valid(png, info, PNG_INFO_tRNS))
        png_set_tRNS_to_alpha(png);
    if (png_get_bit_depth(png, info) == 16)
        png_set_strip_16(png);
    if (png_get_color_type(png, info) == PNG_COLOR_TYPE_GRAY ||
        png_get_color_type(png, info) == PNG_COLOR_TYPE_GRAY_ALPHA)
        png_set_gray_to_rgb(png);
    if (png_get_color_type(png, info) & PNG_COLOR_MASK_ALPHA)
        png_set_strip_alpha(png);
    png_read_update_info(png, info);
    out->w = w;
    out->h = h;
    out->rgb = malloc((size_t)w * h * 3u);
    if (!out->rgb) {
        png_destroy_read_struct(&png, &info, NULL);
        return -1;
    }
    png_bytep *rows = malloc(sizeof(png_bytep) * h);
    if (!rows) {
        free(out->rgb);
        out->rgb = NULL;
        png_destroy_read_struct(&png, &info, NULL);
        return -1;
    }
    for (uint32_t y = 0; y < h; y++)
        rows[y] = out->rgb + (size_t)y * w * 3u;
    png_read_image(png, rows);
    free(rows);
    png_destroy_read_struct(&png, &info, NULL);
    return 0;
}
#endif

#ifdef ALLDAV_HAVE_LIBWEBP
static int pv_decode_webp(const unsigned char *in, size_t len, uint64_t max_pixels,
                          pv_image_t *out) {
#ifdef ALLDAV_HAVE_LIBWEBPDEMUX
    /* Animated WebP: the still decoder rejects ANIM files, and
     * Discord-style emotes are commonly animated. Decode the
     * first frame through the demuxer (composited full-canvas
     * RGBA; the anim decoder supports no plain-RGB mode) when
     * demux is probed in. Still images fall through to the
     * plain decode below. */
    {
        WebPData data = {in, len};
        WebPAnimDecoderOptions opts;
        WebPAnimDecoderOptionsInit(&opts);
        opts.color_mode = MODE_RGBA;
        WebPAnimDecoder *dec = WebPAnimDecoderNew(&data, &opts);
        if (dec) {
            WebPAnimInfo info;
            int done = 0;
            if (WebPAnimDecoderGetInfo(dec, &info) && info.canvas_width > 0 &&
                info.canvas_height > 0) {
                if (!pv_pixels_ok((uint32_t)info.canvas_width, (uint32_t)info.canvas_height,
                                  max_pixels)) {
                    WebPAnimDecoderDelete(dec);
                    return -1;
                }
                uint8_t *buf = NULL;
                int timestamp = 0;
                if (WebPAnimDecoderGetNext(dec, &buf, &timestamp)) {
                    size_t npix8 = (size_t)info.canvas_width * (size_t)info.canvas_height;
                    size_t need8 = npix8 * 3u;
                    unsigned char *rgb = malloc(need8 ? need8 : 1);
                    if (rgb) {
                        for (size_t i = 0; i < npix8; i++) {
                            rgb[i * 3 + 0] = buf[i * 4 + 0];
                            rgb[i * 3 + 1] = buf[i * 4 + 1];
                            rgb[i * 3 + 2] = buf[i * 4 + 2];
                        }
                        out->rgb = rgb;
                        out->w = (uint32_t)info.canvas_width;
                        out->h = (uint32_t)info.canvas_height;
                        done = 1;
                    }
                }
            }
            WebPAnimDecoderDelete(dec);
            if (done)
                return 0;
        }
    }
#endif
    int w = 0, h = 0;
    if (!WebPGetInfo(in, len, &w, &h) || w <= 0 || h <= 0)
        return -1;
    if (!pv_pixels_ok((uint32_t)w, (uint32_t)h, max_pixels))
        return -1;
    out->rgb = WebPDecodeRGB(in, len, &w, &h);
    if (!out->rgb)
        return -1;
    out->w = (uint32_t)w;
    out->h = (uint32_t)h;
    return 0;
}
#endif

/* GIF: hand-rolled first-frame decoder (docs/thumbnails-design.md:
 * no permissive lib chosen; a bounded LZW reader is small and
 * fuzzable, and needs no probe). Parses the header, global
 * color table, and the first image descriptor only (extensions
 * skipped; animation/disposal ignored - thumbnails want the
 * first frame). All reads are bounds-checked against len; the
 * pixel cap is enforced from the descriptor before decoding.
 * Out-of-palette indices or a truncated stream are decode
 * failures, never reads past the input or the output. */
static int pv_decode_gif(const unsigned char *in, size_t len, uint64_t max_pixels,
                         pv_image_t *out) {
    if (len < 13 || (memcmp(in, "GIF87a", 6) != 0 && memcmp(in, "GIF89a", 6) != 0))
        return -1;
    const unsigned char *gct = NULL;
    size_t gct_colors = 0;
    size_t pos = 13;
    if (in[10] & 0x80) {
        gct_colors = (size_t)1 << ((in[10] & 0x07) + 1);
        gct = in + pos;
        pos += gct_colors * 3;
        if (pos > len)
            return -1;
    }
    /* walk blocks to the first image descriptor */
    const unsigned char *pal = NULL;
    size_t pal_colors = 0;
    uint32_t iw = 0, ih = 0;
    bool interlace = false;
    int min_code = 0;
    size_t data_pos = 0;
    for (;;) {
        if (pos >= len)
            return -1;
        unsigned char block = in[pos++];
        if (block == 0x21) { /* extension: label + sub-blocks */
            if (pos >= len)
                return -1;
            pos++; /* label */
            for (;;) {
                if (pos >= len)
                    return -1;
                size_t nb = in[pos++];
                if (nb == 0)
                    break;
                pos += nb;
                if (pos > len)
                    return -1;
            }
        } else if (block == 0x2c) { /* image descriptor */
            if (pos + 9 > len)
                return -1;
            iw = (uint32_t)in[pos + 4] | ((uint32_t)in[pos + 5] << 8);
            ih = (uint32_t)in[pos + 6] | ((uint32_t)in[pos + 7] << 8);
            unsigned char packed = in[pos + 8];
            pos += 9;
            pal = gct;
            pal_colors = gct_colors;
            if (packed & 0x80) {
                pal_colors = (size_t)1 << ((packed & 0x07) + 1);
                pal = in + pos;
                pos += pal_colors * 3;
                if (pos > len)
                    return -1;
            }
            interlace = (packed & 0x40) != 0;
            if (!pal || iw == 0 || ih == 0 || !pv_pixels_ok(iw, ih, max_pixels))
                return -1;
            if (pos >= len)
                return -1;
            min_code = in[pos++];
            if (min_code < 2 || min_code > 8)
                return -1;
            data_pos = pos;
            break;
        } else {
            return -1; /* trailer (0x3b) before any image, or junk */
        }
    }
    /* LZW-decode the sub-block stream into indices. */
    uint64_t npix64 = (uint64_t)iw * ih;
    if (npix64 > (uint64_t)SIZE_MAX)
        return -1;
    size_t npix = (size_t)npix64;
    /* calloc: any index the stream somehow fails to produce
     * (frame_done padding paths) reads as palette entry 0
     * rather than uninitialized heap */
    unsigned char *idx = calloc(npix, 1);
    if (!idx)
        return -1;
    int rc = -1;
    /* dictionary: prefix code (-1 for roots), suffix byte */
    int16_t prefix[4096];
    unsigned char suffix[4096];
    unsigned char stack[4096];
    const int clear = 1 << min_code;
    const int eoi = clear + 1;
    int width = min_code + 1;
    int next_code = eoi + 1;
    int prev_code = -1;
    size_t produced = 0;
    unsigned int bitbuf = 0;
    int bitcnt = 0;
    size_t seg_left = 0; /* payload bytes left in current sub-block */
    for (;;) {
        /* pull the next code (LSB-first bit order) */
        while (bitcnt < width) {
            if (seg_left == 0) {
                if (data_pos >= len)
                    goto done; /* truncated stream */
                seg_left = in[data_pos++];
                if (seg_left == 0)
                    goto done; /* block terminator before frame end */
            }
            if (data_pos >= len)
                goto done; /* sub-block claims bytes past the input */
            bitbuf |= (unsigned int)in[data_pos++] << bitcnt;
            bitcnt += 8;
            seg_left--;
        }
        int code = (int)(bitbuf & ((1u << width) - 1));
        bitbuf >>= width;
        bitcnt -= width;
        if (code == clear) {
            width = min_code + 1;
            next_code = eoi + 1;
            prev_code = -1;
            continue;
        }
        if (code == eoi)
            break;
        if (prev_code < 0) {
            /* first code after a clear: must be a root literal,
             * emitted alone, no dictionary entry yet */
            if (code >= clear)
                goto done;
            if (produced >= npix)
                goto frame_done;
            idx[produced++] = (unsigned char)code;
            prev_code = code;
            continue;
        }
        if (code > next_code)
            goto done; /* corrupt stream */
        /* expand code into stack (reversed). KwKwK: code ==
         * next_code names the entry this very step adds:
         * prev_string + first_char(prev_string), modeled by
         * pushing a placeholder patched with its first byte. */
        int sp = 0;
        int c = (code == next_code) ? prev_code : code;
        if (code == next_code)
            stack[sp++] = 0;
        int first_char = -1;
        for (;;) {
            if (c < clear) {
                first_char = c;
                break;
            }
            if (c >= next_code || sp >= (int)sizeof(stack))
                goto done;
            stack[sp++] = suffix[c];
            c = prefix[c];
        }
        stack[sp++] = (unsigned char)first_char;
        if (code == next_code)
            stack[0] = (unsigned char)first_char;
        /* dictionary: prev_string + first_char(current string) */
        if (next_code < 4096) {
            prefix[next_code] = (int16_t)prev_code;
            suffix[next_code] = (unsigned char)first_char;
            next_code++;
            if (next_code == (1 << width) && width < 12)
                width++;
        }
        /* emit reversed */
        while (sp > 0) {
            if (produced >= npix)
                goto frame_done; /* frame complete; ignore padding */
            idx[produced++] = stack[--sp];
        }
        prev_code = code;
        if (produced >= npix)
            break;
    }
frame_done:
    if (produced != npix)
        goto done;
    {
        unsigned char *rgb = malloc(npix * 3);
        if (!rgb)
            goto done;
        static const int istart[4] = {0, 4, 2, 1};
        static const int istep[4] = {8, 8, 4, 2};
        for (uint32_t y = 0; y < ih; y++) {
            uint32_t dy = y;
            if (interlace) {
                /* row y in stream order -> display row */
                uint32_t rows_left = y;
                dy = 0;
                for (int p = 0; p < 4; p++) {
                    uint32_t cnt = 0;
                    for (uint32_t r = (uint32_t)istart[p]; r < ih; r += (uint32_t)istep[p])
                        cnt++;
                    if (rows_left < cnt) {
                        dy = (uint32_t)istart[p] + rows_left * (uint32_t)istep[p];
                        break;
                    }
                    rows_left -= cnt;
                }
            }
            const unsigned char *srow = idx + (size_t)y * iw;
            unsigned char *drow = rgb + (size_t)dy * iw * 3;
            for (uint32_t x = 0; x < iw; x++) {
                unsigned int pi = srow[x];
                if (pi >= pal_colors) {
                    free(rgb);
                    goto done;
                }
                drow[x * 3 + 0] = pal[pi * 3 + 0];
                drow[x * 3 + 1] = pal[pi * 3 + 1];
                drow[x * 3 + 2] = pal[pi * 3 + 2];
            }
        }
        out->rgb = rgb;
        out->w = iw;
        out->h = ih;
        rc = 0;
    }
done:
    free(idx);
    return rc;
}

#ifdef ALLDAV_HAVE_LIBHEIF
/* HEIF/HEIC (HEVC items) and AVIF (AV1 items) through libheif:
 * the reader parses the container, the primary image handle
 * carries the coded size (pixel cap checked before any decode),
 * and heif_decode_image converts to interleaved RGB24. The
 * decoded plane stride may exceed w*3 - copy row by row. */
static int pv_decode_heif(const unsigned char *in, size_t len, uint64_t max_pixels,
                          pv_image_t *out) {
    struct heif_context *ctx = heif_context_alloc();
    if (!ctx)
        return -1;
    struct heif_error err = heif_context_read_from_memory(ctx, in, len, NULL);
    if (err.code != heif_error_Ok) {
        heif_context_free(ctx);
        return -1;
    }
    struct heif_image_handle *handle = NULL;
    err = heif_context_get_primary_image_handle(ctx, &handle);
    if (err.code != heif_error_Ok || !handle) {
        heif_context_free(ctx);
        return -1;
    }
    int iw = heif_image_handle_get_ispe_width(handle);
    int ih = heif_image_handle_get_ispe_height(handle);
    int rc = -1;
    struct heif_image *img = NULL;
    if (iw > 0 && ih > 0 && pv_pixels_ok((uint32_t)iw, (uint32_t)ih, max_pixels)) {
        struct heif_decoding_options *opts = heif_decoding_options_alloc();
        err =
            heif_decode_image(handle, &img, heif_colorspace_RGB, heif_chroma_interleaved_RGB, opts);
        if (opts)
            heif_decoding_options_free(opts);
        if (err.code == heif_error_Ok && img) {
            /* Size the copy from the decoded plane itself: the
             * signalled ISPE size is not guaranteed to match what
             * the decoder produced, and rows may be padded. */
            int w = heif_image_get_width(img, heif_channel_interleaved);
            int h = heif_image_get_height(img, heif_channel_interleaved);
            size_t stride = 0;
            const uint8_t *plane =
                heif_image_get_plane_readonly2(img, heif_channel_interleaved, &stride);
            if (plane && w > 0 && h > 0 && stride >= (size_t)w * 3u &&
                pv_pixels_ok((uint32_t)w, (uint32_t)h, max_pixels)) {
                out->rgb = malloc((size_t)w * (size_t)h * 3u);
                if (out->rgb) {
                    for (int y = 0; y < h; y++)
                        memcpy(out->rgb + (size_t)y * (size_t)w * 3u, plane + (size_t)y * stride,
                               (size_t)w * 3u);
                    out->w = (uint32_t)w;
                    out->h = (uint32_t)h;
                    rc = 0;
                }
            }
        }
    }
    if (img)
        heif_image_release(img);
    heif_image_handle_release(handle);
    heif_context_free(ctx);
    return rc;
}
#endif

/* ---------------------------------------------------------------- */
/* resample: area-average when shrinking, bilinear when growing     */
/* ---------------------------------------------------------------- */

static void pv_sample(const pv_image_t *src, double sx, double sy, unsigned char rgb[3]) {
    double x0 = sx, y0 = sy;
    double x1 = x0 + 1.0, y1 = y0 + 1.0;
    long ix0 = (long)x0, iy0 = (long)y0;
    long ix1 = (long)(x1 - 1e-9), iy1 = (long)(y1 - 1e-9);
    if (ix0 < 0)
        ix0 = 0;
    if (iy0 < 0)
        iy0 = 0;
    if (ix1 >= (long)src->w)
        ix1 = (long)src->w - 1;
    if (iy1 >= (long)src->h)
        iy1 = (long)src->h - 1;
    if (ix1 < ix0)
        ix1 = ix0;
    if (iy1 < iy0)
        iy1 = iy0;
    double wsum = 0, r = 0, g = 0, b = 0;
    for (long y = iy0; y <= iy1; y++) {
        double wy =
            (y1 < (double)(y + 1) ? y1 : (double)(y + 1)) - (y0 > (double)y ? y0 : (double)y);
        if (wy <= 0)
            continue;
        for (long x = ix0; x <= ix1; x++) {
            double wx =
                (x1 < (double)(x + 1) ? x1 : (double)(x + 1)) - (x0 > (double)x ? x0 : (double)x);
            if (wx <= 0)
                continue;
            double wgt = wx * wy;
            const unsigned char *p = src->rgb + ((size_t)y * src->w + (size_t)x) * 3u;
            r += p[0] * wgt;
            g += p[1] * wgt;
            b += p[2] * wgt;
            wsum += wgt;
        }
    }
    if (wsum <= 0) {
        rgb[0] = rgb[1] = rgb[2] = 255;
        return;
    }
    rgb[0] = (unsigned char)(r / wsum + 0.5);
    rgb[1] = (unsigned char)(g / wsum + 0.5);
    rgb[2] = (unsigned char)(b / wsum + 0.5);
}

static int pv_resample(pv_image_t *io, uint32_t tw, uint32_t th, int mode) {
    uint32_t sw = io->w, sh = io->h;
    if (sw == 0 || sh == 0 || tw == 0 || th == 0)
        return -1;
    uint32_t dw = tw, dh = th;
    double cx0 = 0, cy0 = 0, cx1 = sw, cy1 = sh;
    if (mode == 0) { /* fit: preserve aspect inside the box */
        double scale = (double)tw / sw < (double)th / sh ? (double)tw / sw : (double)th / sh;
        dw = (uint32_t)(sw * scale + 0.5);
        dh = (uint32_t)(sh * scale + 0.5);
        if (dw == 0)
            dw = 1;
        if (dh == 0)
            dh = 1;
    } else if (mode == 1) { /* cover: crop center to box aspect */
        double aspect = (double)tw / th;
        double saspect = (double)sw / sh;
        if (saspect > aspect) {
            cx1 = cx0 = (sw - sh * aspect) / 2.0;
            cx1 += sh * aspect;
        } else {
            cy0 = (sh - sw / aspect) / 2.0;
            cy1 = cy0 + sw / aspect;
        }
    }
    /* mode 2: stretch the whole frame to the box */
    if (dw == sw && dh == sh && mode != 1)
        return 0; /* already at target size (fit that needs no scale) */
    unsigned char *dst = malloc((size_t)dw * dh * 3u);
    if (!dst)
        return -1;
    double stepx = (cx1 - cx0) / dw;
    double stepy = (cy1 - cy0) / dh;
    for (uint32_t y = 0; y < dh; y++) {
        double sy = cy0 + y * stepy;
        for (uint32_t x = 0; x < dw; x++) {
            double sx = cx0 + x * stepx;
            unsigned char rgb[3];
            pv_sample(io, sx, sy, rgb);
            unsigned char *d = dst + ((size_t)y * dw + x) * 3u;
            d[0] = rgb[0];
            d[1] = rgb[1];
            d[2] = rgb[2];
        }
    }
    free(io->rgb);
    io->rgb = dst;
    io->w = dw;
    io->h = dh;
    return 0;
}

/* ---------------------------------------------------------------- */
/* JPEG encode                                                      */
/* ---------------------------------------------------------------- */

#ifdef ALLDAV_HAVE_LIBJPEG
static int pv_encode_jpeg(const pv_image_t *img, unsigned char **out, size_t *outlen) {
    struct jpeg_compress_struct cinfo;
    pv_jpeg_err_t jerr;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = pv_jpeg_error_exit;
    unsigned char *mem = NULL;
    unsigned long memlen = 0;
    if (setjmp(jerr.jb)) {
        jpeg_destroy_compress(&cinfo);
        free(mem);
        return -1;
    }
    jpeg_create_compress(&cinfo);
    jpeg_mem_dest(&cinfo, &mem, &memlen);
    cinfo.image_width = img->w;
    cinfo.image_height = img->h;
    cinfo.input_components = 3;
    cinfo.in_color_space = JCS_RGB;
    jpeg_set_defaults(&cinfo);
    jpeg_set_quality(&cinfo, PV_JPEG_QUALITY, TRUE);
    jpeg_start_compress(&cinfo, TRUE);
    while (cinfo.next_scanline < cinfo.image_height) {
        unsigned char *row = img->rgb + (size_t)cinfo.next_scanline * img->w * 3u;
        (void)jpeg_write_scanlines(&cinfo, &row, 1);
    }
    jpeg_finish_compress(&cinfo);
    jpeg_destroy_compress(&cinfo);
    *out = mem;
    *outlen = memlen;
    return 0;
}
#endif

/* ---------------------------------------------------------------- */

static int pv_decode_any(const unsigned char *in, size_t len, uint64_t max_pixels,
                         pv_image_t *out) {
    (void)max_pixels; /* unused when no codec is compiled in */
    memset(out, 0, sizeof(*out));
    if (len >= 3 && in[0] == 0xff && in[1] == 0xd8 && in[2] == 0xff) {
#ifdef ALLDAV_HAVE_LIBJPEG
        return pv_decode_jpeg(in, len, max_pixels, out) == 0 ? 1 : -1;
#else
        return 0;
#endif
    }
    if (len >= 8 && in[0] == 0x89 && memcmp(in + 1, "PNG\r\n\x1a\n", 7) == 0) {
#ifdef ALLDAV_HAVE_LIBPNG
        return pv_decode_png(in, len, max_pixels, out) == 0 ? 1 : -1;
#else
        return 0;
#endif
    }
    if (len >= 12 && memcmp(in, "RIFF", 4) == 0 && memcmp(in + 8, "WEBP", 4) == 0) {
#ifdef ALLDAV_HAVE_LIBWEBP
        return pv_decode_webp(in, len, max_pixels, out) == 0 ? 1 : -1;
#else
        return 0;
#endif
    }
    if (len >= 6 && memcmp(in, "GIF8", 4) == 0)
        return pv_decode_gif(in, len, max_pixels, out) == 0 ? 1 : -1;
    /* ISOBMFF: size(4) "ftyp" major-brand(4) - HEIF-image and AVIF
     * brands route to libheif (one API decodes both; which
     * decoder plugs in is libheif's linkage). */
    if (len >= 12 && memcmp(in + 4, "ftyp", 4) == 0) {
        static const char *const heif_brands[] = {"heic", "heix", "hevc", "hevx", "heim",
                                                  "heis", "hevm", "hevs", "mif1", "mif2",
                                                  "msf1", "avif", "avis"};
        for (size_t i = 0; i < sizeof(heif_brands) / sizeof(heif_brands[0]); i++) {
            if (memcmp(in + 8, heif_brands[i], 4) == 0) {
#ifdef ALLDAV_HAVE_LIBHEIF
                return pv_decode_heif(in, len, max_pixels, out) == 0 ? 1 : -1;
#else
                return 0;
#endif
            }
        }
        return 0; /* some other ISOBMFF flavour: unsupported */
    }
    return 0; /* unknown format: unsupported (TIFF/SVG deferred) */
}

/* ---------------------------------------------------------------- */
/* video posters: ffmpeg grandchild, one PPM frame back             */
/* ---------------------------------------------------------------- */

/* Parse a binary PPM (P6) header from the accumulator: returns 1
 * and fills w/h/hdrlen (byte offset where pixel data begins) on
 * success, 0 when more bytes are needed, -1 on malformed input.
 * The ffmpeg ppm muxer emits no comments; the tokenizer still
 * skips them. maxval must be 255 (8-bit samples). */
static int pv_ppm_header(const unsigned char *b, size_t n, uint32_t *out_w, uint32_t *out_h,
                         size_t *out_hdrlen) {
    size_t i = 0;
    if (n < 2)
        return 0;
    if (b[0] != 'P' || b[1] != '6')
        return -1;
    i = 2;
    unsigned long long tok[3] = {0, 0, 0};
    for (int t = 0; t < 3; t++) {
        /* skip whitespace and #-comments */
        for (;;) {
            if (i >= n)
                return 0;
            unsigned char c = b[i];
            if (c == '#') {
                while (i < n && b[i] != '\n')
                    i++;
                continue;
            }
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                i++;
                continue;
            }
            break;
        }
        if (i >= n)
            return 0;
        if (b[i] < '0' || b[i] > '9')
            return -1;
        unsigned long long v = 0;
        while (i < n && b[i] >= '0' && b[i] <= '9') {
            v = v * 10 + (unsigned long long)(b[i] - '0');
            if (v > 0xffffffffULL)
                return -1;
            i++;
        }
        if (i >= n)
            return 0; /* token or its terminator not fully here yet */
        tok[t] = v;
    }
    /* exactly one whitespace byte separates maxval from pixels */
    if (i >= n)
        return 0;
    if (!(b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n'))
        return -1;
    if (tok[2] != 255 || tok[0] == 0 || tok[1] == 0 || tok[0] > 0xffffffffULL ||
        tok[1] > 0xffffffffULL)
        return -1;
    *out_w = (uint32_t)tok[0];
    *out_h = (uint32_t)tok[1];
    *out_hdrlen = i + 1;
    return 1;
}

/* Kind 1 (video): hand the source file on PV_SRC_FD to an
 * ffmpeg grandchild as a seekable /dev/fd path, read back its
 * first video frame as PPM, hand the pixels to the shared
 * resample/encode path. Returns 1 on success (out filled), 0
 * when ffmpeg cannot be spawned at all (missing binary:
 * unsupported), -1 on decode failure. The grandchild
 * inherits this helper's rlimits; its stdin/stderr are
 * /dev/null, stdout is a pipe, and it inherits no protocol
 * fd. Pixel cap is checked on the PPM header before the
 * (potentially large) pixel payload is accepted.
 *
 * The input MUST be seekable: phone MOV/MP4 files carry the
 * moov atom at the end, and ffmpeg's mov demuxer fails on a
 * non-seekable pipe once the file outgrows its buffering
 * ("partial file" - measured on 5.6 MiB iPhone MOVs, while
 * the same file decodes instantly from a path). The parent
 * hands us a real file fd, so /dev/fd/<n> gives ffmpeg a
 * seekable stream with its own offset. Where /dev/fd is not
 * mounted (minimal VMs), the source is spooled to a 0600
 * temp file and that path is handed over instead. A
 * non-regular source is rejected.
 *
 * Address space: pv_harden's 1 GiB suits the still-image
 * codecs but starves ffmpeg's HEVC decoder, whose thread
 * arenas and buffer reservations exceed it (measured: fails
 * at 1 GiB, works at 2 GiB for a 320x240 HEVC clip). The
 * limit is virtual reservation space, not resident memory,
 * so the video arm raises it to 8 GiB before spawning; the
 * parent timeout and the jail bound real resource use. */
static int pv_decode_video(uint64_t in_len, uint64_t max_pixels, const char *ffmpeg_path,
                           pv_image_t *out) {
    {
        struct rlimit rl;
        if (getrlimit(RLIMIT_AS, &rl) == 0) {
            rl.rlim_cur = rl.rlim_max; /* ceiling set by pv_harden */
            (void)setrlimit(RLIMIT_AS, &rl);
        }
    }
    /* the source must be a seekable regular file (see the
     * comment above); anything else is a decode failure */
    {
        struct stat st;
        if (fstat(PV_SRC_FD, &st) != 0 || !S_ISREG(st.st_mode))
            return -1;
    }
    /* resolve a seekable path for ffmpeg: /dev/fd/<n> when
     * the fd filesystem is mounted (jails, most installs),
     * else a spool temp file holding a copy of the source
     * (minimal VMs without fdescfs). The spool file is
     * 0600 from mkstemp, unlinked only after the grandchild
     * is reaped (ffmpeg opens it by path at exec). */
    static char fd_path[32];
    snprintf(fd_path, sizeof(fd_path), "/dev/fd/%d", PV_SRC_FD);
    char spool_path[64];
    spool_path[0] = '\0';
    const char *input_path = NULL;
    {
        int probe = open(fd_path, O_RDONLY);
        if (probe >= 0) {
            close(probe);
            input_path = fd_path;
        }
    }
    if (!input_path) {
        struct rlimit rl;
        /* the spool can reach the parent-bounded video cap;
         * FSIZE is raised for the copy only (the grandchild
         * inherits it - writes stay bounded by in_len) */
        rl.rlim_cur = rl.rlim_max = (rlim_t)in_len + 4096;
        (void)setrlimit(RLIMIT_FSIZE, &rl);
        (void)signal(SIGXFSZ, SIG_IGN); /* EFBIG instead of death */
        static const char spool_tmpl[] = "/tmp/alldav-pv-XXXXXX";
        memcpy(spool_path, spool_tmpl, sizeof(spool_tmpl));
        int sfd = mkstemp(spool_path);
        if (sfd < 0)
            return 0; /* no spool possible: unsupported here */
        {
            unsigned char buf[65536];
            uint64_t left = in_len;
            bool ok = true;
            while (left > 0) {
                size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);
                ssize_t r = read(PV_SRC_FD, buf, want);
                if (r > 0) {
                    ssize_t off = 0;
                    while (off < r) {
                        ssize_t w = write(sfd, buf + off, (size_t)(r - off));
                        if (w < 0) {
                            if (errno == EINTR)
                                continue;
                            ok = false;
                            break;
                        }
                        off += w;
                    }
                    left -= (uint64_t)r;
                    if (!ok)
                        break;
                } else if (r == 0) {
                    break; /* file shrank under us: decode short */
                } else if (errno != EINTR) {
                    ok = false;
                    break;
                }
            }
            if (ok && lseek(sfd, 0, SEEK_SET) < 0)
                ok = false;
            if (!ok) {
                close(sfd);
                unlink(spool_path);
                return -1;
            }
        }
        close(sfd);
        input_path = spool_path;
    }
    int pout[2] = {-1, -1};
    if (pipe(pout) != 0)
        goto fail_pipes;
    int devnull = open("/dev/null", O_RDWR);
    if (devnull < 0)
        goto fail_pipes;
    {
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
        (void)posix_spawn_file_actions_adddup2(&fa, pout[1], STDOUT_FILENO);
        (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
        (void)posix_spawn_file_actions_addclose(&fa, pout[0]);
        (void)posix_spawn_file_actions_addclose(&fa, pout[1]);
        (void)posix_spawn_file_actions_addclose(&fa, devnull);
        (void)posix_spawn_file_actions_addclose(&fa, PV_FD);
        (void)posix_spawn_file_actions_addclose(&fa, PV_OUT_FD);
        /* PV_SRC_FD deliberately stays open in the child on
         * the /dev/fd path: ffmpeg opens it itself (own
         * offset, seekable). On the spool path the child
         * inherits it harmlessly (closed by exec CLOEXEC? no:
         * it stays open but unused - harmless either way) */
        char *const ffargv[] = {(char *)ffmpeg_path,
                                "-hide_banner",
                                "-loglevel",
                                "error",
                                "-an",
                                "-sn",
                                "-dn",
                                "-i",
                                (char *)input_path,
                                "-map",
                                "0:v:0",
                                "-frames:v",
                                "1",
                                "-f",
                                "image2pipe",
                                "-c:v",
                                "ppm",
                                "pipe:1",
                                NULL};
        pid_t pid = -1;
        int src = posix_spawn(&pid, ffmpeg_path, &fa, NULL, ffargv, environ);
        posix_spawn_file_actions_destroy(&fa);
        (void)close(devnull);
        if (src != 0) {
            close(pout[0]);
            close(pout[1]);
            if (spool_path[0])
                unlink(spool_path);
            return src == ENOENT ? 0 : -1;
        }
        /* read loop: consume the grandchild's PPM stdout on
         * pout[0] (nonblocking under poll) until the first
         * frame is complete or the pipe closes */
        close(pout[1]);
        int rfd = pout[0];
        int fl = fcntl(rfd, F_GETFL, 0);
        if (fl >= 0)
            (void)fcntl(rfd, F_SETFL, fl | O_NONBLOCK);

        unsigned char rdbuf[65536];
        bool have_header = false, got_frame = false, ff_eof = false;
        unsigned char *hdr_acc = NULL;
        size_t hdr_len = 0, hdr_cap = 0;
        unsigned char *pixels = NULL;
        size_t pixels_len = 0, pixels_need = 0;
        uint32_t fw = 0, fh = 0;
        while (!got_frame && !ff_eof) {
            struct pollfd pfd;
            pfd.fd = rfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, 500);
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (pr == 0)
                continue; /* parent timeout / alarm bounds the stall */
            bool bad = false;
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t r = read(rfd, rdbuf, sizeof(rdbuf));
                if (r == 0 || (r < 0 && errno != EINTR && errno != EAGAIN)) {
                    ff_eof = true;
                } else if (r > 0) {
                    size_t off = 0, left = (size_t)r;
                    while (left > 0 && !bad && !got_frame) {
                        if (!have_header) {
                            size_t room = hdr_cap - hdr_len;
                            if (room == 0) {
                                if (hdr_cap >= 65536) {
                                    bad = true;
                                    break;
                                }
                                size_t ncap = hdr_cap ? hdr_cap * 2 : 4096;
                                unsigned char *nb = realloc(hdr_acc, ncap);
                                if (!nb) {
                                    bad = true;
                                    break;
                                }
                                hdr_acc = nb;
                                hdr_cap = ncap;
                                room = hdr_cap - hdr_len;
                            }
                            size_t take = left < room ? left : room;
                            memcpy(hdr_acc + hdr_len, rdbuf + off, take);
                            hdr_len += take;
                            off += take;
                            left -= take;
                            size_t hdrlen = 0;
                            int ph = pv_ppm_header(hdr_acc, hdr_len, &fw, &fh, &hdrlen);
                            if (ph < 0) {
                                bad = true;
                                break;
                            }
                            if (ph == 1) {
                                if (!pv_pixels_ok(fw, fh, max_pixels)) {
                                    bad = true;
                                    break;
                                }
                                __uint128_t need128 = (__uint128_t)fw * fh * 3u;
                                if (need128 > ((__uint128_t)1 << 62)) {
                                    bad = true;
                                    break;
                                }
                                pixels_need = (size_t)need128;
                                pixels = malloc(pixels_need ? pixels_need : 1);
                                if (!pixels) {
                                    bad = true;
                                    break;
                                }
                                have_header = true;
                                /* move any post-header bytes that
                                 * arrived in this chunk */
                                size_t over = hdr_len - hdrlen;
                                if (over > 0) {
                                    if (over > pixels_need)
                                        over = pixels_need;
                                    memcpy(pixels, hdr_acc + hdrlen, over);
                                    pixels_len = over;
                                }
                                free(hdr_acc);
                                hdr_acc = NULL;
                                hdr_len = hdr_cap = 0;
                                if (pixels_len >= pixels_need)
                                    got_frame = true;
                            }
                        } else {
                            size_t room = pixels_need - pixels_len;
                            size_t take = left < room ? left : room;
                            memcpy(pixels + pixels_len, rdbuf + off, take);
                            pixels_len += take;
                            off += take;
                            left -= take;
                            if (pixels_len >= pixels_need)
                                got_frame = true;
                        }
                    }
                }
            }
            if (bad)
                break;
        }
        close(rfd);
        /* deterministic cleanup: the grandchild either exited
         * on its own (frame complete / EOF) or is killed here;
         * waitpid reaps it either way */
        (void)kill(pid, SIGKILL);
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR)
            ;
        free(hdr_acc);
        if (spool_path[0])
            unlink(spool_path); /* grandchild reaped: safe */
        if (got_frame && pixels) {
            out->rgb = pixels;
            out->w = fw;
            out->h = fh;
            return 1;
        }
        free(pixels);
        return -1;
    }

fail_pipes:
    if (pout[0] >= 0)
        close(pout[0]);
    if (pout[1] >= 0)
        close(pout[1]);
    if (spool_path[0])
        unlink(spool_path);
    return -1;
}

int main(int argc, char **argv) {
    (void)signal(SIGPIPE, SIG_DFL);
    pv_harden();
    pv_close_extra_fds();
    const char *ffmpeg_path = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : PV_DEFAULT_FFMPEG;

    char header[256];
    if (pv_read_line(header, sizeof(header)) < 0)
        return 2;
    /* pv_read_line keeps the terminator; strip it before parsing */
    size_t hlen = strlen(header);
    while (hlen > 0 && (header[hlen - 1] == '\n' || header[hlen - 1] == '\r'))
        header[--hlen] = '\0';
    unsigned tw = 0, th = 0, mode = 0;
    unsigned long long max_pixels = 0, in_len = 0;
    unsigned kind = 0;
    {
        char *p = header;
        char *end = NULL;
        bool ok = strncmp(p, "ALLDAV-PV1 ", 11) == 0;
        if (ok) {
            p += 11;
            unsigned long long v[6] = {0, 0, 0, 0, 0, 0};
            int nf = 0;
            for (int i = 0; ok && i < 5; i++) {
                errno = 0;
                v[i] = strtoull(p, &end, 10);
                ok = errno == 0 && end != p && (*end == ' ' || *end == '\0');
                p = ok ? end + (*end == ' ') : p;
                nf = i + 1;
            }
            /* optional 6th field: kind (0 image, 1 video) */
            if (ok && *end == ' ') {
                errno = 0;
                v[5] = strtoull(end + 1, &end, 10);
                ok = errno == 0 && *end == '\0';
                if (ok)
                    nf = 6;
            }
            ok = ok && *end == '\0';
            if (ok) {
                tw = (unsigned)v[0];
                th = (unsigned)v[1];
                mode = (unsigned)v[2];
                max_pixels = v[3];
                in_len = v[4];
                kind = nf == 6 ? (unsigned)v[5] : 0;
                ok = v[0] <= 0xffffffffULL && v[1] <= 0xffffffffULL && v[2] <= 2 && in_len != 0 &&
                     kind <= 1 &&
                     (kind == 1 ? in_len <= PV_MAX_VIDEO_HARD : in_len <= PV_MAX_INPUT_HARD);
            }
        }
        if (!ok || tw == 0 || th == 0) {
            (void)pv_reply_one('E', NULL, 0);
            return 2;
        }
    }
    if (kind == 1) {
        pv_image_t vimg;
        memset(&vimg, 0, sizeof(vimg));
        int vdec = pv_decode_video(in_len, max_pixels, ffmpeg_path, &vimg);
        if (vdec == 0) {
            (void)pv_reply_one('U', NULL, 0);
            return 0;
        }
        if (vdec < 0) {
            (void)pv_reply_one('E', NULL, 0);
            return 0;
        }
        if (pv_resample(&vimg, tw, th, (int)mode) != 0) {
            free(vimg.rgb);
            (void)pv_reply_one('E', NULL, 0);
            return 0;
        }
#ifdef ALLDAV_HAVE_LIBJPEG
        unsigned char *vjpg = NULL;
        size_t vjpglen = 0;
        if (pv_encode_jpeg(&vimg, &vjpg, &vjpglen) != 0 || vjpglen == 0 ||
            vjpglen > PV_MAX_OUTPUT_HARD) {
            free(vjpg);
            free(vimg.rgb);
            (void)pv_reply_one('E', NULL, 0);
            return 0;
        }
        int vrc = pv_reply_one('O', vjpg, vjpglen);
        free(vjpg);
        free(vimg.rgb);
        return vrc == 0 ? 0 : 2;
#else
        free(vimg.rgb);
        (void)pv_reply_one('U', NULL, 0);
        return 0;
#endif
    }
    unsigned char *in = malloc((size_t)in_len);
    if (!in) {
        (void)pv_reply_one('E', NULL, 0);
        return 2;
    }
    if (pv_read_all(in, (size_t)in_len) != 0) {
        free(in);
        (void)pv_reply_one('E', NULL, 0);
        return 2;
    }

    /* orientation rides the raw bytes (decoders never rotate);
     * parse before the buffer is released */
    int orientation = pv_image_orientation(in, (size_t)in_len);
    pv_image_t img;
    int dec = pv_decode_any(in, (size_t)in_len, max_pixels, &img);
    free(in);
    if (dec == 0) {
        (void)pv_reply_one('U', NULL, 0);
        return 0;
    }
    if (dec < 0) {
        (void)pv_reply_one('E', NULL, 0);
        return 0;
    }
    if (pv_apply_orientation(&img, orientation) != 0) {
        free(img.rgb);
        (void)pv_reply_one('E', NULL, 0);
        return 0;
    }
    if (pv_resample(&img, tw, th, (int)mode) != 0) {
        free(img.rgb);
        (void)pv_reply_one('E', NULL, 0);
        return 0;
    }
#ifdef ALLDAV_HAVE_LIBJPEG
    unsigned char *jpg = NULL;
    size_t jpglen = 0;
    if (pv_encode_jpeg(&img, &jpg, &jpglen) != 0 || jpglen == 0 || jpglen > PV_MAX_OUTPUT_HARD) {
        free(jpg);
        free(img.rgb);
        (void)pv_reply_one('E', NULL, 0);
        return 0;
    }
    int rc = pv_reply_one('O', jpg, jpglen);
    free(jpg);
    free(img.rgb);
    return rc == 0 ? 0 : 2;
#else
    free(img.rgb);
    (void)pv_reply_one('U', NULL, 0);
    return 0;
#endif
}
