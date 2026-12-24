/* alldavd-preview: one-shot image-thumbnail decode helper.
 *
 * Protocol (two pipes dup2'd by the parent: reads arrive on
 * fd 3, replies leave on fd 4):
 *   parent -> helper: header line "ALLDAV-PV1 <w> <h> <mode>
 *                     <max_pixels> <in_len>\n" then in_len bytes
 *                     of source image, then pipe close.
 *   helper -> parent: one status byte ('O' ok, 'U' unsupported
 *                     format, 'E' decode error) followed on 'O'
 *                     by JPEG bytes until EOF; helper exits 0.
 * mode: 0 = fit within box (preserve aspect), 1 = cover-crop to
 * box, 2 = stretch to exact box.
 *
 * The daemon never links codec libraries; every decode of
 * attacker-controlled bytes happens here, after fd hygiene and
 * rlimits are applied (docs/thumbnails-design.md Sec. 5.1). The
 * parent validates the returned JPEG before caching/serving.
 *
 * Build-time probes gate each codec (ALLDAV_HAVE_LIBJPEG,
 * ALLDAV_HAVE_LIBPNG, ALLDAV_HAVE_LIBWEBP); a format without a
 * probed codec answers 'U'. The helper always builds.
 */
#define _GNU_SOURCE 1
#define _DEFAULT_SOURCE 1

#include <dirent.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#ifdef ALLDAV_HAVE_LIBJPEG
#include <jpeglib.h>
#endif
#ifdef ALLDAV_HAVE_LIBPNG
#include <png.h>
#endif
#ifdef ALLDAV_HAVE_LIBWEBP
#include <webp/decode.h>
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
#define PV_MAX_INPUT_HARD ((unsigned long long)256 * 1024 * 1024)
#define PV_MAX_OUTPUT_HARD ((size_t)32 * 1024 * 1024)
#define PV_JPEG_QUALITY 85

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
            if (fd > PV_OUT_FD && fd != dfd)
                close((int)fd);
        }
        closedir(d);
        return;
    }
    long maxfds = sysconf(_SC_OPEN_MAX);
    if (maxfds > 65536)
        maxfds = 65536;
    for (long fd = PV_OUT_FD + 1; fd < maxfds; fd++)
        close((int)fd);
}

static void pv_harden(void) {
    struct rlimit rl;
    /* CPU seconds: decode work is short; the parent timeout is
     * the real bound, this is the backstop. */
    rl.rlim_cur = 20;
    rl.rlim_max = 20;
    (void)setrlimit(RLIMIT_CPU, &rl);
    /* Address space: 1 GiB covers a 100 MP RGB decode (300 MiB)
     * plus codec working set with headroom. */
    rl.rlim_cur = (rlim_t)1024 * 1024 * 1024;
    rl.rlim_max = rl.rlim_cur;
    (void)setrlimit(RLIMIT_AS, &rl);
    /* No file writes of any size: a rogue codec writing a temp
     * file dies on SIGXFSZ instead of persisting anything. The
     * limit is nonzero because some kernels apply RLIMIT_FSIZE
     * to pipes as well (the protocol channel itself); 1 MiB
     * bounds file writes without ever tripping the protocol. */
    rl.rlim_cur = (rlim_t)1024 * 1024;
    rl.rlim_max = rl.rlim_cur;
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
    return 0; /* unknown format: unsupported (GIF/TIFF/SVG deferred) */
}

int main(void) {
    (void)signal(SIGPIPE, SIG_DFL);
    pv_harden();
    pv_close_extra_fds();

    char header[256];
    if (pv_read_line(header, sizeof(header)) < 0)
        return 2;
    /* pv_read_line keeps the terminator; strip it before parsing */
    size_t hlen = strlen(header);
    while (hlen > 0 && (header[hlen - 1] == '\n' || header[hlen - 1] == '\r'))
        header[--hlen] = '\0';
    unsigned tw = 0, th = 0, mode = 0;
    unsigned long long max_pixels = 0, in_len = 0;
    {
        char *p = header;
        char *end = NULL;
        bool ok = strncmp(p, "ALLDAV-PV1 ", 11) == 0;
        if (ok) {
            p += 11;
            unsigned long long v[5] = {0, 0, 0, 0, 0};
            for (int i = 0; ok && i < 5; i++) {
                errno = 0;
                v[i] = strtoull(p, &end, 10);
                ok = errno == 0 && end != p && (*end == ' ' || *end == '\0');
                p = ok ? end + (*end == ' ') : p;
            }
            ok = ok && *end == '\0';
            if (ok) {
                tw = (unsigned)v[0];
                th = (unsigned)v[1];
                mode = (unsigned)v[2];
                max_pixels = v[3];
                in_len = v[4];
                ok = v[0] <= 0xffffffffULL && v[1] <= 0xffffffffULL && v[2] <= 2 && in_len != 0 &&
                     in_len <= PV_MAX_INPUT_HARD;
            }
        }
        if (!ok || tw == 0 || th == 0) {
            (void)pv_reply_one('E', NULL, 0);
            return 2;
        }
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
