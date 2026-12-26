/* Minimal JPEG EXIF reader for Nextcloud photo metadata.
 *
 * Parses the first APP1 segment carrying "Exif\0\0" and, inside
 * its TIFF stream, the tags the files layer needs:
 *   0x9003 DateTimeOriginal (ExifIFD, ASCII "YYYY:MM:DD HH:MM:SS")
 *   0x9011 OffsetTimeOriginal (ASCII "+HH:MM"/"-HH:MM")
 *   0x0132 DateTime (IFD0 fallback for the capture stamp)
 *   GPSLatitudeRef/GPSLatitude, GPSLongitudeRef/GPSLongitude
 *   (GPSIFD, three unsigned rationals each + N/E/S/W ref)
 *   0x0112 Orientation (IFD0, SHORT)
 *
 * The parser is total: every read is bounds-checked against the
 * caller's buffer, offsets and counts are validated before use,
 * sub-IFD pointers are followed at most one level (no cycles),
 * and malformed input yields "field absent", never a crash or a
 * fabricated value. No allocation; the output struct carries
 * fixed buffers the caller formats from. */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/util.h"

#include <string.h>

#define EXIF_TAG_ORIENTATION 0x0112u
#define EXIF_TAG_DATETIME 0x0132u
#define EXIF_TAG_EXIFIFD 0x8769u
#define EXIF_TAG_GPSIFD 0x8825u
#define EXIF_TAG_DATETIME_ORIGINAL 0x9003u
#define EXIF_TAG_OFFSET_TIME_ORIGINAL 0x9011u
#define EXIF_TAG_GPS_LAT_REF 0x0001u
#define EXIF_TAG_GPS_LAT 0x0002u
#define EXIF_TAG_GPS_LON_REF 0x0003u
#define EXIF_TAG_GPS_LON 0x0004u

#define TIFF_BYTE 1u
#define TIFF_ASCII 2u
#define TIFF_SHORT 3u
#define TIFF_LONG 4u
#define TIFF_RATIONAL 5u

typedef struct {
    const unsigned char *base; /* TIFF header start */
    size_t len;
    bool le;
} exif_tiff_t;

static uint16_t ex_rd16(const exif_tiff_t *t, size_t off) {
    const unsigned char *p = t->base + off;
    if (t->le)
        return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t ex_rd32(const exif_tiff_t *t, size_t off) {
    const unsigned char *p = t->base + off;
    if (t->le)
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static size_t ex_type_size(uint16_t type) {
    switch (type) {
    case TIFF_BYTE:
    case TIFF_ASCII:
        return 1;
    case TIFF_SHORT:
        return 2;
    case TIFF_LONG:
        return 4;
    case TIFF_RATIONAL: /* numerator+denominator pair of LONGs */
        return 8;
    default:
        return 0;
    }
}

typedef struct {
    uint16_t tag;
    uint16_t type;
    uint32_t count;
    size_t value_off; /* absolute offset into TIFF stream */
} exif_entry_t;

/* Resolve an entry's value bytes. Inline values (<=4 bytes) live
 * in the value field itself; larger values are offset-referenced.
 * Returns false (entry unusable) on any range violation. */
static bool ex_entry_bytes(const exif_tiff_t *t, const exif_entry_t *e, const unsigned char **ptr,
                           size_t *nbyte) {
    size_t unit = ex_type_size(e->type);
    if (unit == 0 || e->count == 0)
        return false;
    /* 64-bit product: a 32-bit count times a unit of at most 8 can
     * never wrap, on any size_t width, so the range check below is
     * the single authority on plausibility. */
    uint64_t total64 = (uint64_t)e->count * (uint64_t)unit;
    if (total64 > (uint64_t)t->len + 4)
        return false;
    size_t total = (size_t)total64;
    *nbyte = total;
    if (total <= 4) {
        *ptr = t->base + e->value_off;
        return true;
    }
    uint32_t off = ex_rd32(t, e->value_off);
    if ((size_t)off > t->len || total > t->len - (size_t)off)
        return false;
    *ptr = t->base + off;
    return true;
}

/* Walk one IFD, invoking `cb` per entry. Malformed directory
 * (bad count, truncated entries) ends the walk quietly: the count
 * is clamped to what the buffer actually holds. */
typedef void (*exif_visit_fn)(void *ud, const exif_tiff_t *t, const exif_entry_t *e);

static void ex_walk_ifd(const exif_tiff_t *t, uint32_t ifd_off, exif_visit_fn cb, void *ud) {
    if ((size_t)ifd_off > t->len || t->len - (size_t)ifd_off < 2)
        return;
    uint32_t count = ex_rd16(t, ifd_off);
    size_t avail = (t->len - (size_t)ifd_off - 2) / 12;
    if (count > avail)
        count = (uint32_t)avail;
    for (uint32_t i = 0; i < count; i++) {
        size_t eoff = (size_t)ifd_off + 2 + (size_t)i * 12;
        exif_entry_t e;
        e.tag = ex_rd16(t, eoff);
        e.type = ex_rd16(t, eoff + 2);
        e.count = ex_rd32(t, eoff + 4);
        e.value_off = eoff + 8;
        cb(ud, t, &e);
    }
}

/* Sub-IFD pointer tag value (LONG, count 1), or 0. The type/count
 * requirements are checked after the generic entry validation, so
 * every malformed shape funnels through the same bounds logic. */
static uint32_t ex_ptr_value(const exif_tiff_t *t, const exif_entry_t *e) {
    const unsigned char *p = NULL;
    size_t n = 0;
    if (!ex_entry_bytes(t, e, &p, &n) || n != 4 || e->count != 1 || e->type != TIFF_LONG)
        return 0;
    return ex_rd32(t, (size_t)(p - t->base));
}

typedef struct {
    char datetime[20];
    bool datetime_is_original; /* ExifIFD DateTimeOriginal won over IFD0 */
    char offset[8];            /* OffsetTimeOriginal: pairs with DTO only */
    char lat_ref;
    char lon_ref;
    uint32_t lat_num[3], lat_den[3], lon_num[3], lon_den[3];
    bool have_lat, have_lon;
    uint16_t orientation;
    uint32_t exif_ifd, gps_ifd;
} exif_collect_t;

static void ex_copy_ascii(char *dst, size_t cap, const unsigned char *p, size_t n) {
    /* TIFF ASCII is NUL-terminated; copy at most cap-1 bytes of the
     * string proper and always terminate. Unused tail stays zeroed
     * by the caller's memset, so partial copies read as shorter
     * strings rather than garbage. */
    size_t want = n;
    while (want > 0 && p[want - 1] == '\0')
        want--;
    if (want >= cap)
        want = cap - 1;
    memcpy(dst, p, want);
    dst[want] = '\0';
}

static void ex_collect_main(void *ud, const exif_tiff_t *t, const exif_entry_t *e) {
    exif_collect_t *c = ud;
    const unsigned char *p = NULL;
    size_t n = 0;
    switch (e->tag) {
    case EXIF_TAG_EXIFIFD:
        c->exif_ifd = ex_ptr_value(t, e);
        break;
    case EXIF_TAG_GPSIFD:
        c->gps_ifd = ex_ptr_value(t, e);
        break;
    case EXIF_TAG_DATETIME:
        if (e->type == TIFF_ASCII && ex_entry_bytes(t, e, &p, &n))
            ex_copy_ascii(c->datetime, sizeof(c->datetime), p, n);
        break;
    case EXIF_TAG_ORIENTATION:
        if (e->count >= 1 && e->type == TIFF_SHORT && ex_entry_bytes(t, e, &p, &n) && n >= 2) {
            uint16_t v = ex_rd16(t, (size_t)(p - t->base));
            if (v >= 1 && v <= 8)
                c->orientation = v;
        }
        break;
    default:
        break;
    }
}

static bool ex_valid_datetime(const char *s) {
    /* "YYYY:MM:DD HH:MM:SS" exactly 19 chars + NUL. */
    if (!s || strlen(s) != 19)
        return false;
    for (size_t i = 0; i < 19; i++) {
        char ch = s[i];
        if (i == 4 || i == 7) {
            if (ch != ':')
                return false;
        } else if (i == 10) {
            if (ch != ' ')
                return false;
        } else if (i == 13 || i == 16) {
            if (ch != ':')
                return false;
        } else if (ch < '0' || ch > '9') {
            return false;
        }
    }
    unsigned mo = (unsigned)(s[5] - '0') * 10u + (unsigned)(s[6] - '0');
    unsigned d = (unsigned)(s[8] - '0') * 10u + (unsigned)(s[9] - '0');
    unsigned h = (unsigned)(s[11] - '0') * 10u + (unsigned)(s[12] - '0');
    unsigned mi = (unsigned)(s[14] - '0') * 10u + (unsigned)(s[15] - '0');
    unsigned se = (unsigned)(s[17] - '0') * 10u + (unsigned)(s[18] - '0');
    return mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h <= 23 && mi <= 59 && se <= 60;
}

static bool ex_valid_offset(const char *s) {
    /* "+HH:MM" / "-HH:MM" exactly. */
    if (!s || strlen(s) != 6)
        return false;
    if (s[0] != '+' && s[0] != '-')
        return false;
    if (s[3] != ':')
        return false;
    for (size_t i = 1; i < 6; i++) {
        if (i == 3)
            continue;
        if (s[i] < '0' || s[i] > '9')
            return false;
    }
    unsigned h = (unsigned)(s[1] - '0') * 10u + (unsigned)(s[2] - '0');
    unsigned m = (unsigned)(s[4] - '0') * 10u + (unsigned)(s[5] - '0');
    return h <= 23 && m <= 59;
}

static void ex_collect_exif(void *ud, const exif_tiff_t *t, const exif_entry_t *e) {
    exif_collect_t *c = ud;
    const unsigned char *p = NULL;
    size_t n = 0;
    if (e->tag == EXIF_TAG_DATETIME_ORIGINAL && e->type == TIFF_ASCII &&
        ex_entry_bytes(t, e, &p, &n)) {
        /* Only a well-formed stamp replaces the IFD0 fallback:
         * cameras routinely leave zeroed/placeholder values in
         * DateTimeOriginal while IFD0 DateTime is real. */
        char tmp[20];
        memset(tmp, 0, sizeof(tmp));
        ex_copy_ascii(tmp, sizeof(tmp), p, n);
        if (ex_valid_datetime(tmp)) {
            memcpy(c->datetime, tmp, sizeof(tmp));
            c->datetime_is_original = true;
        }
    } else if (e->tag == EXIF_TAG_OFFSET_TIME_ORIGINAL && e->type == TIFF_ASCII &&
               ex_entry_bytes(t, e, &p, &n)) {
        ex_copy_ascii(c->offset, sizeof(c->offset), p, n);
    }
}

static void ex_collect_gps(void *ud, const exif_tiff_t *t, const exif_entry_t *e) {
    exif_collect_t *c = ud;
    const unsigned char *p = NULL;
    size_t n = 0;
    switch (e->tag) {
    case EXIF_TAG_GPS_LAT_REF:
    case EXIF_TAG_GPS_LON_REF:
        if (e->type == TIFF_ASCII && e->count >= 2 && ex_entry_bytes(t, e, &p, &n) && n >= 1 &&
            (p[0] == 'N' || p[0] == 'S' || p[0] == 'E' || p[0] == 'W')) {
            if (e->tag == EXIF_TAG_GPS_LAT_REF)
                c->lat_ref = (char)p[0];
            else
                c->lon_ref = (char)p[0];
        }
        break;
    case EXIF_TAG_GPS_LAT:
    case EXIF_TAG_GPS_LON:
        if (e->type != TIFF_RATIONAL || e->count < 3 || !ex_entry_bytes(t, e, &p, &n) || n < 24)
            break;
        {
            size_t base = (size_t)(p - t->base);
            uint32_t *num = e->tag == EXIF_TAG_GPS_LAT ? c->lat_num : c->lon_num;
            uint32_t *den = e->tag == EXIF_TAG_GPS_LAT ? c->lat_den : c->lon_den;
            bool ok = true;
            for (size_t i = 0; i < 3; i++) {
                num[i] = ex_rd32(t, base + i * 8);
                den[i] = ex_rd32(t, base + i * 8 + 4);
                if (den[i] == 0)
                    ok = false;
            }
            if (ok) {
                if (e->tag == EXIF_TAG_GPS_LAT)
                    c->have_lat = true;
                else
                    c->have_lon = true;
            }
        }
        break;
    default:
        break;
    }
}

/* Days-from-civil (Howard Hinnant's algorithm), proleptic Gregorian. */
static int64_t ex_days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? 0u - 3u : 9u)) + 2u) / 5u + d - 1;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static bool ex_parse_datetime(const char *s, const char *offset, int64_t *epoch_out) {
    if (!ex_valid_datetime(s))
        return false;
    int year = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');
    unsigned mo = (unsigned)(s[5] - '0') * 10u + (unsigned)(s[6] - '0');
    unsigned d = (unsigned)(s[8] - '0') * 10u + (unsigned)(s[9] - '0');
    unsigned h = (unsigned)(s[11] - '0') * 10u + (unsigned)(s[12] - '0');
    unsigned mi = (unsigned)(s[14] - '0') * 10u + (unsigned)(s[15] - '0');
    unsigned se = (unsigned)(s[17] - '0') * 10u + (unsigned)(s[18] - '0');
    int64_t epoch = ex_days_from_civil(year, mo, d) * 86400 + (int64_t)h * 3600 + (int64_t)mi * 60 +
                    (int64_t)se;
    if (offset && ex_valid_offset(offset)) {
        long zh = (long)(offset[1] - '0') * 10 + (offset[2] - '0');
        long zm = (long)(offset[4] - '0') * 10 + (offset[5] - '0');
        long zoff = zh * 3600 + zm * 60;
        epoch -= offset[0] == '-' ? -zoff : zoff;
    }
    *epoch_out = epoch;
    return true;
}

static double ex_rational(uint32_t num, uint32_t den) {
    return den ? (double)num / (double)den : 0.0;
}

static double ex_dms_to_degrees(const uint32_t num[3], const uint32_t den[3]) {
    double d = ex_rational(num[0], den[0]);
    double m = ex_rational(num[1], den[1]);
    double s = ex_rational(num[2], den[2]);
    return d + m / 60.0 + s / 3600.0;
}

int ad_exif_parse_jpeg(const unsigned char *in, size_t len, ad_exif_t *out) {
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!in || len < 4 || in[0] != 0xff || in[1] != 0xd8)
        return -1;

    /* Walk JPEG segments to the first APP1 "Exif\0\0". */
    const unsigned char *tiff = NULL;
    size_t tiff_len = 0;
    size_t pos = 2;
    while (pos + 4 <= len) {
        if (in[pos] != 0xff)
            return -1;
        unsigned char marker = in[pos + 1];
        if (marker == 0xda || marker == 0xd9)
            break;
        if (marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
            pos += 2;
            continue;
        }
        /* pos + 4 <= len is the loop guard */
        uint32_t seglen = ((uint32_t)in[pos + 2] << 8) | (uint32_t)in[pos + 3];
        if (seglen < 2 || (size_t)seglen > len - pos - 2)
            return -1;
        if (marker == 0xe1 && seglen >= 8 && memcmp(in + pos + 4, "Exif\0\0", 6) == 0) {
            tiff = in + pos + 10;
            tiff_len = seglen - 8;
            break;
        }
        pos += 2 + (size_t)seglen;
    }
    if (!tiff || tiff_len < 8)
        return -1;

    exif_tiff_t t;
    t.base = tiff;
    t.len = tiff_len;
    if (tiff[0] == 'I' && tiff[1] == 'I' && tiff[2] == 42 && tiff[3] == 0)
        t.le = true;
    else if (tiff[0] == 'M' && tiff[1] == 'M' && tiff[2] == 0 && tiff[3] == 42)
        t.le = false;
    else
        return -1;

    exif_collect_t c;
    memset(&c, 0, sizeof(c));
    uint32_t ifd0 = ex_rd32(&t, 4);
    ex_walk_ifd(&t, ifd0, ex_collect_main, &c);
    if (c.exif_ifd && c.exif_ifd != ifd0)
        ex_walk_ifd(&t, c.exif_ifd, ex_collect_exif, &c);
    if (c.gps_ifd && c.gps_ifd != ifd0)
        ex_walk_ifd(&t, c.gps_ifd, ex_collect_gps, &c);

    out->orientation = c.orientation;
    /* OffsetTimeOriginal pairs with DateTimeOriginal only; the IFD0
     * DateTime fallback has no offset tag in scope and is read as
     * the wall clock it is. */
    const char *use_offset = (c.datetime_is_original && c.offset[0]) ? c.offset : NULL;
    if (c.datetime[0] && ex_parse_datetime(c.datetime, use_offset, &out->original_epoch)) {
        out->has_original = true;
    }
    if (c.have_lat && c.lat_ref && c.have_lon && c.lon_ref) {
        double lat = ex_dms_to_degrees(c.lat_num, c.lat_den);
        double lon = ex_dms_to_degrees(c.lon_num, c.lon_den);
        if (c.lat_ref == 'S')
            lat = -lat;
        if (c.lon_ref == 'W')
            lon = -lon;
        if (lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0) {
            out->latitude = lat;
            out->longitude = lon;
            out->has_gps = true;
        }
    }
    return 0;
}
