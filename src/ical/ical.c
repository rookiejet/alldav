#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * libadical - iCalendar semantics over libical (DESIGN Sec. 7).
 * See include/alldav/ical.h for the contract. Recurrence enumeration is
 * bounded by the query window; overrides (RECURRENCE-ID components in
 * the same resource) substitute their occurrence.
 */
#include "alldav/ical.h"
#include <ctype.h>
#include <ical.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef struct ad_ical ad_ical_t;

struct ad_ical_comp {
    icalcomponent *comp; /* borrowed from ad_ical root */
    const ad_ical_t *ical;
};

struct ad_ical {
    icalcomponent *root; /* VCALENDAR, owned */
    ad_ical_comp_t *views;
    size_t nviews;
    /* Zones built from this calendar's VTIMEZONE components; values in
       the tree may point at them, so they outlive root until free(). */
    icaltimezone **zones;
    size_t nzones;
};

/* ---------------- small helpers ---------------- */

static bool kind_in(const char *kind, const char *const *set) {
    if (!kind)
        return false;
    if (!set)
        return true;
    for (size_t i = 0; set[i]; i++)
        if (strcmp(set[i], kind) == 0)
            return true;
    return false;
}

static bool is_scheduling_kind(const char *kind) {
    static const char *const kinds[] = {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", NULL};
    return kind_in(kind, kinds);
}

/* Default zone for floating times and DATE values in the current
 * report evaluation: the collection's calendar-timezone when the
 * caller supplied one (RFC 4791 Sec. 7.3: floating times and dates
 * are interpreted in the calendar timezone), else UTC. Set per
 * report by ad_ical_set_default_zone(); read by tt_to_time(). One
 * report is evaluated by one thread at a time in both adapters
 * today (libical parsing is serialised for the same reason), so no
 * locking; revisit when evaluation is parallelised. */
static _Thread_local icaltimezone *g_default_zone;

/* Normalise an icaltimetype to time_t (UTC). Times with an explicit
 * zone convert from it. Floating times and DATE values take the
 * default zone above (UTC when none is set); DATE values are
 * midnight in that zone. */
static time_t tt_to_time(struct icaltimetype t) {
    if (icaltime_is_null_time(t))
        return 0;
    if (t.zone) {
        struct icaltimetype u = icaltime_convert_to_zone(t, icaltimezone_get_utc_timezone());
        return icaltime_as_timet(u);
    }
    {
        struct icaltimetype u = t;
        u.zone = g_default_zone ? g_default_zone : icaltimezone_get_utc_timezone();
        if (u.is_date) {
            /* A DATE is midnight in the default zone. Widen to a
               datetime first: icaltime_convert_to_zone() ignores the
               zone offset for date values and would pin midnight to
               UTC regardless of the default zone. */
            u.is_date = 0;
            u.hour = 0;
            u.minute = 0;
            u.second = 0;
        }
        u = icaltime_convert_to_zone(u, icaltimezone_get_utc_timezone());
        return icaltime_as_timet(u);
    }
}

void ad_ical_set_default_zone(const char *tzid) {
    g_default_zone = NULL;
    if (!tzid || !tzid[0])
        return;
    icaltimezone *z = icaltimezone_get_builtin_timezone(tzid);
    if (!z)
        z = icaltimezone_get_builtin_timezone_from_tzid(tzid);
    g_default_zone = z; /* NULL (unknown zone) leaves the UTC fallback */
}

static icalproperty *find_prop(icalcomponent *comp, icalproperty_kind kind) {
    return icalcomponent_get_first_property(comp, kind);
}

static const char *prop_text(icalcomponent *comp, icalproperty_kind kind) {
    icalproperty *p = find_prop(comp, kind);
    if (!p)
        return NULL;
    return icalproperty_get_value_as_string(p);
}

/* DTSTART (output, may be null time) and duration in seconds. */
static time_t comp_duration(icalcomponent *comp_in, struct icaltimetype *dtstart_out) {
    icalcomponent *comp = comp_in;
    icalproperty *ds = find_prop(comp, ICAL_DTSTART_PROPERTY);
    if (ds && dtstart_out)
        *dtstart_out = icalproperty_get_dtstart(ds);
    else if (dtstart_out)
        *dtstart_out = icaltime_null_time();
    icalproperty *de = find_prop(comp, ICAL_DTEND_PROPERTY);
    if (ds && de) {
        time_t ta = tt_to_time(icalproperty_get_dtstart(ds));
        time_t tb = tt_to_time(icalproperty_get_dtend(de));
        return tb > ta ? tb - ta : 0;
    }
    icalproperty *du = find_prop(comp, ICAL_DURATION_PROPERTY);
    if (du) {
        struct icaldurationtype d = icalproperty_get_duration(du);
        if (!icaldurationtype_is_bad_duration(d))
            return (time_t)icaldurationtype_as_int(d);
    }
    return 0;
}

/* Zone to re-emit occurrence times in: the master's DTSTART zone. */
static const icaltimezone *comp_zone(icalcomponent *comp) {
    icalproperty *ds = find_prop(comp, ICAL_DTSTART_PROPERTY);
    if (!ds)
        return icaltimezone_get_utc_timezone();
    struct icaltimetype t = icalproperty_get_dtstart(ds);
    return t.zone ? t.zone : icaltimezone_get_utc_timezone();
}

/* ---------------- occurrence enumeration ---------------- */

typedef struct {
    time_t start;
    time_t end;
    const ad_ical_comp_t *override; /* RECURRENCE-ID component or NULL */
} occ_t;

typedef struct {
    occ_t *v;
    size_t n, cap;
} occ_list_t;

static int occ_push(occ_list_t *l, occ_t o) {
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 16;
        occ_t *nv = realloc(l->v, nc * sizeof(*nv));
        if (!nv)
            return -1;
        l->v = nv;
        l->cap = nc;
    }
    l->v[l->n++] = o;
    return 0;
}

static bool time_in_list(const time_t *list, size_t n, time_t t) {
    for (size_t i = 0; i < n; i++)
        if (list[i] == t)
            return true;
    return false;
}

static int push_time(time_t **arr, size_t *n, size_t *cap, time_t t) {
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 16;
        time_t *nv = realloc(*arr, nc * sizeof(*nv));
        if (!nv)
            return -1;
        *arr = nv;
        *cap = nc;
    }
    (*arr)[(*n)++] = t;
    return 0;
}

static int cmp_occ(const void *a, const void *b) {
    const occ_t *x = a, *y = b;
    if (x->start != y->start)
        return (x->start > y->start) - (x->start < y->start);
    return (x->end > y->end) - (x->end < y->end);
}

/* Collect times from a multi-valued date/time property (EXDATE/RDATE).
 * PERIOD values contribute start (and end when ends_out != NULL). */
static int collect_multitimes(icalcomponent *comp, icalproperty_kind kind, bool periods,
                              time_t **starts_out, size_t *ns_out, time_t **ends_out,
                              size_t *ne_out) {
    time_t *starts = NULL, *ends = NULL;
    size_t ns = 0, cap = 0, ne = 0, ecap = 0;
    *starts_out = NULL;
    *ns_out = 0;
    if (ends_out) {
        *ends_out = NULL;
        *ne_out = 0;
    }
    for (icalproperty *p = icalcomponent_get_first_property(comp, kind); p;
         p = icalcomponent_get_next_property(comp, kind)) {
        const char *sval = icalproperty_get_value_as_string(p);
        if (!sval)
            continue;
        if (icalvalue_isa(icalproperty_get_value(p)) == ICAL_PERIOD_VALUE) {
            char buf[160];
            snprintf(buf, sizeof(buf), "%s", sval);
            char *slash = strchr(buf, '/');
            if (!slash)
                continue;
            *slash = '\0';
            struct icaltimetype a = icaltime_from_string(buf);
            if (icaltime_is_null_time(a))
                continue;
            time_t ta = tt_to_time(a);
            if (push_time(&starts, &ns, &cap, ta) != 0)
                goto oom;
            if (ends_out) {
                time_t tb;
                struct icaldurationtype d = icaldurationtype_from_string(slash + 1);
                if (!icaldurationtype_is_bad_duration(d))
                    tb = ta + (time_t)icaldurationtype_as_int(d);
                else {
                    struct icaltimetype b = icaltime_from_string(slash + 1);
                    tb = icaltime_is_null_time(b) ? ta : tt_to_time(b);
                }
                if (push_time(&ends, &ne, &ecap, tb) != 0)
                    goto oom;
            }
        } else {
            /* values may be comma-separated within one property */
            char buf[512];
            snprintf(buf, sizeof(buf), "%s", sval);
            icaltimezone *tz = NULL;
            icalparameter *tzp = icalproperty_get_first_parameter(p, ICAL_TZID_PARAMETER);
            if (tzp) {
                char *ps = icalparameter_as_ical_string_r(tzp);
                if (ps) {
                    const char *tzid = ps;
                    const char *eq = strchr(ps, '=');
                    if (eq)
                        tzid = eq + 1;
                    tz = icaltimezone_get_builtin_timezone_from_tzid(tzid);
                    free(ps);
                }
            }
            char *save = NULL;
            for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
                struct icaltimetype z = icaltime_from_string(tok);
                if (tz && !icaltime_is_null_time(z) && !z.zone)
                    z.zone = tz;
                if (icaltime_is_null_time(z))
                    continue;
                time_t ta = tt_to_time(z);
                if (push_time(&starts, &ns, &cap, ta) != 0)
                    goto oom;
                if (ends_out && push_time(&ends, &ne, &ecap, ta) != 0)
                    goto oom;
            }
        }
        (void)periods;
    }
    *starts_out = starts;
    *ns_out = ns;
    if (ends_out) {
        *ends_out = ends;
        *ne_out = ne;
    }
    return 0;
oom:
    free(starts);
    free(ends);
    return -1;
}

/* Enumerate occurrences of a master component with start < bound
 * (bound==0 => up to cap occurrences). EXDATE/EXRULE subtracted;
 * sibling RECURRENCE-ID overrides (same UID) attach to their
 * occurrence. Returns 0 ok, 1 more than cap precede bound, -1 OOM. */
static int enumerate_occs(const ad_ical_t *ical, const ad_ical_comp_t *master, time_t bound,
                          size_t cap, occ_list_t *out) {
    icalcomponent *comp = master->comp;
    struct icaltimetype dtstart;
    time_t dur = comp_duration(comp, &dtstart);
    if (icaltime_is_null_time(dtstart))
        return 0;

    time_t *excl = NULL;
    size_t nexcl = 0, exclcap = 0;
    if (collect_multitimes(comp, ICAL_EXDATE_PROPERTY, false, &excl, &nexcl, NULL, NULL) != 0)
        return -1;
    exclcap = nexcl;
    for (icalproperty *p = icalcomponent_get_first_property(comp, ICAL_EXRULE_PROPERTY); p;
         p = icalcomponent_get_next_property(comp, ICAL_EXRULE_PROPERTY)) {
        icalrecur_iterator *itr = icalrecur_iterator_new(icalproperty_get_exrule(p), dtstart);
        if (!itr)
            continue;
        struct icaltimetype t;
        while (!icaltime_is_null_time(t = icalrecur_iterator_next(itr))) {
            time_t tt = tt_to_time(t);
            if (bound != 0 && tt >= bound)
                break;
            if (push_time(&excl, &nexcl, &exclcap, tt) != 0) {
                icalrecur_iterator_free(itr);
                free(excl);
                return -1;
            }
            if (bound == 0 && nexcl > cap + 4096)
                break;
        }
        icalrecur_iterator_free(itr);
    }

    const char *uid = prop_text(comp, ICAL_UID_PROPERTY);
    typedef struct {
        time_t rid;
        const ad_ical_comp_t *comp;
    } ovr_t;
    ovr_t *ovrs = NULL;
    size_t novr = 0, ovrcap = 0;
    if (uid) {
        for (size_t i = 0; i < ad_ical_ncomponents(ical); i++) {
            const ad_ical_comp_t *sib = ad_ical_component(ical, i);
            if (sib->comp == master->comp)
                continue;
            const char *suid = prop_text(sib->comp, ICAL_UID_PROPERTY);
            if (!suid || strcmp(uid, suid) != 0)
                continue;
            icalproperty *rid = find_prop(sib->comp, ICAL_RECURRENCEID_PROPERTY);
            if (!rid)
                continue;
            if (novr == ovrcap) {
                size_t nc = ovrcap ? ovrcap * 2 : 8;
                ovr_t *nv = realloc(ovrs, nc * sizeof(*nv));
                if (!nv) {
                    free(ovrs);
                    free(excl);
                    return -1;
                }
                ovrs = nv;
                ovrcap = nc;
            }
            ovrs[novr].rid = tt_to_time(icalproperty_get_recurrenceid(rid));
            ovrs[novr].comp = sib;
            novr++;
        }
    }

    int over_cap = 0;
    icalrecur_iterator *itr = NULL;
    icalproperty *rrp = find_prop(comp, ICAL_RRULE_PROPERTY);
    if (rrp)
        itr = icalrecur_iterator_new(icalproperty_get_rrule(rrp), dtstart);
    bool first = true;
    for (;;) {
        time_t occ;
        if (itr) {
            struct icaltimetype t = icalrecur_iterator_next(itr);
            if (icaltime_is_null_time(t))
                break;
            occ = tt_to_time(t);
        } else {
            if (!first)
                break;
            occ = tt_to_time(dtstart);
        }
        first = false;
        if (bound != 0 && occ >= bound)
            break;
        if (out->n >= cap) {
            over_cap = 1;
            break;
        }
        if (time_in_list(excl, nexcl, occ))
            continue;
        occ_t o;
        o.start = occ;
        o.end = occ + dur;
        o.override = NULL;
        for (size_t i = 0; i < novr; i++)
            if (ovrs[i].rid == occ)
                o.override = ovrs[i].comp;
        if (occ_push(out, o) != 0) {
            over_cap = -1;
            break;
        }
    }
    if (itr)
        icalrecur_iterator_free(itr);

    if (over_cap == 0) {
        time_t *rs = NULL, *re = NULL;
        size_t nrs = 0, nre = 0;
        if (collect_multitimes(comp, ICAL_RDATE_PROPERTY, true, &rs, &nrs, &re, &nre) != 0) {
            free(ovrs);
            free(excl);
            return -1;
        }
        for (size_t i = 0; i < nrs && over_cap == 0; i++) {
            time_t occ = rs[i];
            if (bound != 0 && occ >= bound)
                continue;
            if (time_in_list(excl, nexcl, occ))
                continue;
            if (out->n >= cap) {
                over_cap = 1;
                break;
            }
            occ_t o;
            o.start = occ;
            o.end = (i < nre && re[i] > occ) ? re[i] : occ + dur;
            o.override = NULL;
            for (size_t kk = 0; kk < novr; kk++)
                if (ovrs[kk].rid == occ)
                    o.override = ovrs[kk].comp;
            if (occ_push(out, o) != 0)
                over_cap = -1;
        }
        free(rs);
        free(re);
    }
    /* overrides the enumeration did not reach (moved instances whose
       new DTSTART differs from the master's schedule) */
    if (over_cap == 0) {
        for (size_t i = 0; i < novr && over_cap == 0; i++) {
            bool seen = false;
            for (size_t kk = 0; kk < out->n; kk++)
                if (out->v[kk].override == ovrs[i].comp) {
                    seen = true;
                    break;
                }
            if (seen)
                continue;
            struct icaltimetype od;
            time_t odur = comp_duration(ovrs[i].comp->comp, &od);
            if (icaltime_is_null_time(od))
                continue;
            time_t os = tt_to_time(od);
            if (bound != 0 && os >= bound)
                continue;
            if (out->n >= cap) {
                over_cap = 1;
                break;
            }
            occ_t o;
            o.start = os;
            o.end = os + odur;
            o.override = ovrs[i].comp;
            if (occ_push(out, o) != 0)
                over_cap = -1;
        }
    }
    free(ovrs);
    free(excl);
    if (over_cap < 0)
        return -1;
    if (out->n > 1)
        qsort(out->v, out->n, sizeof(occ_t), cmp_occ);
    return over_cap;
}

/* Effective interval of an occurrence (override DTSTART wins). */
static void occ_interval(const occ_t *o, time_t *s, time_t *e) {
    *s = o->start;
    *e = o->end;
    if (o->override) {
        struct icaltimetype od;
        time_t odur = comp_duration(o->override->comp, &od);
        if (!icaltime_is_null_time(od)) {
            *s = tt_to_time(od);
            *e = *s + odur;
        }
    }
}

static bool interval_overlaps(time_t s, time_t e, time_t start, time_t end) {
    if (e == s)
        return (start == 0 || s >= start) && (end == 0 || s < end);
    if (start != 0 && e <= start)
        return false;
    if (end != 0 && s >= end)
        return false;
    return true;
}

/* ---------------- public API ---------------- */

/* TZID parameter text, unquoted and without the "TZID=" prefix. */
static char *tzid_param_value(icalproperty *prop) {
    icalparameter *tzp = icalproperty_get_first_parameter(prop, ICAL_TZID_PARAMETER);
    if (!tzp)
        return NULL;
    char *ps = icalparameter_as_ical_string_r(tzp);
    if (!ps)
        return NULL;
    const char *v = ps;
    const char *eq = strchr(ps, '=');
    if (eq)
        v = eq + 1;
    while (*v == '"' || *v == '\'' || *v == ' ' || *v == '\t')
        v++;
    size_t len = strlen(v);
    while (len > 0 &&
           (v[len - 1] == '"' || v[len - 1] == '\'' || v[len - 1] == ' ' || v[len - 1] == '\t'))
        len--;
    char *out = strndup(v, len);
    free(ps);
    return out;
}

/* Resolve a TZID string to a zone: this calendar's VTIMEZONEs first,
 * then libical's builtins (by location name, then by tzid). */
static icaltimezone *lookup_zone(ad_ical_t *ical, const char *tzid) {
    for (size_t i = 0; i < ical->nzones; i++) {
        const char *zt = icaltimezone_get_tzid(ical->zones[i]);
        if (zt && strcmp(zt, tzid) == 0)
            return ical->zones[i];
    }
    icaltimezone *z = icaltimezone_get_builtin_timezone(tzid);
    if (z)
        return z;
    return icaltimezone_get_builtin_timezone_from_tzid(tzid);
}

/* Normalise TZID datetimes libical's parser left floating (see the
 * conversion note in the body). */
static void attach_zones(ad_ical_t *ical, icalcomponent *comp) {
    for (icalproperty *prop = icalcomponent_get_first_property(comp, ICAL_ANY_PROPERTY); prop;
         prop = icalcomponent_get_next_property(comp, ICAL_ANY_PROPERTY)) {
        icalvalue *v = icalproperty_get_value(prop);
        if (!v || icalvalue_isa(v) != ICAL_DATETIME_VALUE)
            continue;
        struct icaltimetype t = icalvalue_get_datetime(v);
        if (icaltime_is_null_time(t) || t.zone)
            continue;
        char *tzid = tzid_param_value(prop);
        if (!tzid)
            continue;
        icaltimezone *tz = lookup_zone(ical, tzid);
        free(tzid);
        if (tz) {
            /* libical values do not retain a zone pointer, and its
               parser only attaches zones found in its own (prefixed)
               builtin tzid table, so normalise at parse time instead:
               convert the value to UTC and drop the TZID parameter.
               The stored bytes are untouched; only our parsed view
               changes, and it keeps the same instant everywhere the
               library re-emits it (expand, free-busy). */
            t.zone = tz;
            struct icaltimetype u = icaltime_convert_to_zone(t, icaltimezone_get_utc_timezone());
            icalvalue *nv = icalvalue_new_datetime(u);
            if (nv) {
                icalproperty_set_value(prop, nv);
                icalproperty_remove_parameter_by_kind(prop, ICAL_TZID_PARAMETER);
            }
        }
    }
    for (icalcomponent *sub = icalcomponent_get_first_component(comp, ICAL_ANY_COMPONENT); sub;
         sub = icalcomponent_get_next_component(comp, ICAL_ANY_COMPONENT))
        attach_zones(ical, sub);
}

/* Build owned zones from the calendar's VTIMEZONE components. */
static void collect_vtimezone_zones(ad_ical_t *ical) {
    size_t cap = 0;
    for (icalcomponent *c = icalcomponent_get_first_component(ical->root, ICAL_VTIMEZONE_COMPONENT);
         c; c = icalcomponent_get_next_component(ical->root, ICAL_VTIMEZONE_COMPONENT)) {
        icalcomponent *clone = icalcomponent_new_clone(c);
        if (!clone)
            continue;
        icaltimezone *z = icaltimezone_new();
        /* libical's set_component returns 1 on success. On failure
           the zone owns no component, but icaltimezone_free(z, 0)
           leaks the zone struct itself; free(z, 1) is required and
           our clone stays ours to free in both failure modes. */
        if (!z || icaltimezone_set_component(z, clone) != 1) {
            if (z)
                icaltimezone_free(z, 1);
            icalcomponent_free(clone);
            continue;
        }
        if (ical->nzones == cap) {
            size_t nc = cap ? cap * 2 : 4;
            icaltimezone **nv = realloc(ical->zones, nc * sizeof(*nv));
            if (!nv) {
                icaltimezone_free(z, 1);
                icalcomponent_free(clone);
                continue;
            }
            ical->zones = nv;
            cap = nc;
        }
        ical->zones[ical->nzones++] = z;
    }
}

int ad_ical_parse(const char *data, size_t len, ad_ical_t **out) {
    if (!data || !out)
        return -1;
    /* exactly one BEGIN:VCALENDAR at a line start (a resource is one
       calendar object; libical's parser would drop a second) */
    {
        size_t nbeg = 0;
        const char *p = data;
        const char *endp = data + len;
        while (p < endp) {
            const char *nl = memchr(p, '\n', (size_t)(endp - p));
            size_t linelen = nl ? (size_t)(nl - p) : (size_t)(endp - p);
            if (linelen > 0 && p[linelen - 1] == '\r')
                linelen--;
            size_t off = 0;
            while (off < linelen && (p[off] == ' ' || p[off] == '\t'))
                off++;
            if (linelen - off >= 15 && memcmp(p + off, "BEGIN:VCALENDAR", 15) == 0)
                nbeg++;
            if (!nl)
                break;
            p = nl + 1;
        }
        if (nbeg != 1)
            return -1;
    }
    ad_ical_t *ical = calloc(1, sizeof(*ical));
    if (!ical)
        return -1;
    char *copy = malloc(len + 1);
    if (!copy) {
        free(ical);
        return -1;
    }
    memcpy(copy, data, len);
    copy[len] = '\0';
    icalcomponent *root = icalparser_parse_string(copy);
    free(copy);
    if (!root || icalcomponent_isa(root) != ICAL_VCALENDAR_COMPONENT) {
        if (root)
            icalcomponent_free(root);
        free(ical);
        return -1;
    }
    ical->root = root;
    collect_vtimezone_zones(ical);
    attach_zones(ical, root);
    size_t n = 0, cap = 0;
    for (icalcomponent *c = icalcomponent_get_first_component(root, ICAL_ANY_COMPONENT); c;
         c = icalcomponent_get_next_component(root, ICAL_ANY_COMPONENT)) {
        if (icalcomponent_isa(c) == ICAL_VTIMEZONE_COMPONENT)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            ad_ical_comp_t *nv = realloc(ical->views, nc * sizeof(*nv));
            if (!nv) {
                ad_ical_free(ical);
                return -1;
            }
            ical->views = nv;
            cap = nc;
        }
        ical->views[n].comp = c;
        ical->views[n].ical = ical;
        n++;
    }
    ical->nviews = n;
    *out = ical;
    return 0;
}

void ad_ical_free(ad_ical_t *ical) {
    if (!ical)
        return;
    if (ical->root)
        icalcomponent_free(ical->root);
    for (size_t i = 0; i < ical->nzones; i++)
        icaltimezone_free(ical->zones[i], 1);
    free(ical->zones);
    free(ical->views);
    free(ical);
}

size_t ad_ical_ncomponents(const ad_ical_t *ical) { return ical ? ical->nviews : 0; }

const ad_ical_comp_t *ad_ical_component(const ad_ical_t *ical, size_t index) {
    if (!ical || index >= ical->nviews)
        return NULL;
    return &ical->views[index];
}

const char *ad_ical_comp_kind(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return "";
    const char *k = icalcomponent_kind_to_string(icalcomponent_isa(comp->comp));
    return k ? k : ""; /* unknown kinds (garbled BEGIN) map to NULL */
}

const char *ad_ical_method(const ad_ical_t *ical) {
    if (!ical || !ical->root)
        return NULL;
    icalproperty *p = icalcomponent_get_first_property(ical->root, ICAL_METHOD_PROPERTY);
    if (!p)
        return NULL;
    return icalproperty_get_value_as_string(p);
}

const char *ad_ical_comp_organizer(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return NULL;
    return prop_text(comp->comp, ICAL_ORGANIZER_PROPERTY);
}

const char *ad_ical_comp_uid(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return NULL;
    return prop_text(comp->comp, ICAL_UID_PROPERTY);
}

const char *ad_ical_comp_recurrence_id(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return NULL;
    return prop_text(comp->comp, ICAL_RECURRENCEID_PROPERTY);
}

bool ad_ical_comp_cancelled(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return false;
    const char *s = prop_text(comp->comp, ICAL_STATUS_PROPERTY);
    return s && strcasecmp(s, "CANCELLED") == 0;
}

size_t ad_ical_comp_attendees(const ad_ical_comp_t *comp, ad_ical_attendee_t *out, size_t cap) {
    size_t n = 0;
    if (!comp || !comp->comp)
        return 0;
    for (icalproperty *p = icalcomponent_get_first_property(comp->comp, ICAL_ATTENDEE_PROPERTY); p;
         p = icalcomponent_get_next_property(comp->comp, ICAL_ATTENDEE_PROPERTY)) {
        if (out && n < cap) {
            out[n].address = icalproperty_get_value_as_string(p);
            out[n].partstat = icalproperty_get_parameter_as_string(p, "PARTSTAT");
            out[n].schedule_agent = icalproperty_get_parameter_as_string(p, "SCHEDULE-AGENT");
        }
        n++;
    }
    return n;
}

const char *ad_ical_uid(const ad_ical_t *ical) {
    if (!ical)
        return NULL;
    for (size_t i = 0; i < ical->nviews; i++) {
        const char *u = prop_text(ical->views[i].comp, ICAL_UID_PROPERTY);
        if (u && u[0])
            return u;
    }
    return NULL;
}

int ad_ical_validate(const ad_ical_t *ical, const char *const *allowed_kinds) {
    if (!ical || !ical->root)
        return -1;
    static const char *const defaults[] = {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", NULL};
    const char *const *allowed = allowed_kinds ? allowed_kinds : defaults;
    if (ical->nviews == 0)
        return -1;
    for (size_t i = 0; i < ical->nviews; i++) {
        const ad_ical_comp_t *c = ad_ical_component(ical, i);
        const char *kind = ad_ical_comp_kind(c);
        if (!kind_in(kind, allowed))
            return -1;
        if (is_scheduling_kind(kind)) {
            const char *u = prop_text(c->comp, ICAL_UID_PROPERTY);
            if (!u || !u[0])
                return -1;
        }
    }
    return 0;
}

bool ad_ical_comp_overlaps(const ad_ical_comp_t *comp, time_t start, time_t end) {
    if (!comp || !comp->comp)
        return false;
    icalcomponent *c = comp->comp;
    const char *kind = ad_ical_comp_kind(comp);
    if (find_prop(c, ICAL_RECURRENCEID_PROPERTY)) {
        /* bare override (its master enumerates it in the query engine) */
        struct icaltimetype ds;
        time_t dur = comp_duration(c, &ds);
        if (icaltime_is_null_time(ds))
            return false;
        time_t s = tt_to_time(ds);
        return interval_overlaps(s, s + dur, start, end);
    }
    if (strcmp(kind, "VTODO") == 0) {
        struct icaltimetype ds;
        time_t dur = comp_duration(c, &ds);
        bool has_ds = !icaltime_is_null_time(ds);
        icalproperty *due = find_prop(c, ICAL_DUE_PROPERTY);
        if (find_prop(c, ICAL_RRULE_PROPERTY) && has_ds && comp->ical) {
            occ_list_t occs = {0};
            size_t cap = end != 0 ? 100000 : 4096;
            int r = enumerate_occs(comp->ical, comp, end, cap, &occs);
            bool hit = false;
            if (r >= 0) {
                time_t span = dur;
                if (due) {
                    time_t dd = tt_to_time(icalproperty_get_due(due));
                    time_t s0 = tt_to_time(ds);
                    span = dd > s0 ? dd - s0 : dur;
                }
                for (size_t i = 0; i < occs.n; i++) {
                    time_t s, e;
                    occ_interval(&occs.v[i], &s, &e);
                    if (due && span > 0)
                        e = s + span;
                    if (interval_overlaps(s, e, start, end)) {
                        hit = true;
                        break;
                    }
                }
            }
            free(occs.v);
            return hit;
        }
        if (has_ds) {
            time_t s = tt_to_time(ds);
            if (due) {
                time_t e = tt_to_time(icalproperty_get_due(due));
                return interval_overlaps(s, e > s ? e : s, start, end);
            }
            return interval_overlaps(s, s + dur, start, end);
        }
        if (due) {
            time_t d = tt_to_time(icalproperty_get_due(due));
            return interval_overlaps(d, d, start, end);
        }
        return true; /* RFC 4791: VTODO without DTSTART/DUE always matches */
    }
    /* VEVENT/VJOURNAL/VFREEBUSY: recurrence-aware test */
    {
        struct icaltimetype ds;
        comp_duration(c, &ds);
        if (icaltime_is_null_time(ds))
            return false;
        occ_list_t occs = {0};
        size_t cap = end != 0 ? 100000 : 4096;
        int r = enumerate_occs(comp->ical, comp, end, cap, &occs);
        bool hit = false;
        if (r >= 0) {
            for (size_t i = 0; i < occs.n; i++) {
                time_t s, e;
                occ_interval(&occs.v[i], &s, &e);
                if (interval_overlaps(s, e, start, end)) {
                    hit = true;
                    break;
                }
            }
        }
        free(occs.v);
        return hit;
    }
}

/* Fire time of each VALARM of `comp` anchored at (base,due,dur);
   returns true if any lands in [start,end). */
static bool alarms_of(icalcomponent *comp, time_t base, time_t due_t, time_t dur, time_t start,
                      time_t end) {
    for (icalcomponent *al = icalcomponent_get_first_component(comp, ICAL_VALARM_COMPONENT); al;
         al = icalcomponent_get_next_component(comp, ICAL_VALARM_COMPONENT)) {
        icalproperty *tr = find_prop(al, ICAL_TRIGGER_PROPERTY);
        if (!tr)
            continue;
        struct icaltriggertype trig = icalproperty_get_trigger(tr);
        time_t fire;
        if (!icaltime_is_null_time(trig.time)) {
            fire = tt_to_time(trig.time);
        } else {
            long off = (long)icaldurationtype_as_int(trig.duration);
            icalparameter *rel = icalproperty_get_first_parameter(tr, ICAL_RELATED_PARAMETER);
            bool rel_end = false;
            if (rel) {
                char *ps = icalparameter_as_ical_string_r(rel);
                if (ps) {
                    const char *eq = strchr(ps, '=');
                    rel_end = eq && strcasecmp(eq + 1, "END") == 0;
                    free(ps);
                }
            }
            time_t anchor = base;
            if (rel_end)
                anchor = due_t ? due_t : base + dur;
            fire = anchor + (time_t)off;
        }
        if ((start == 0 || fire >= start) && (end == 0 || fire < end))
            return true;
    }
    return false;
}

bool ad_ical_comp_alarm_overlaps(const ad_ical_comp_t *comp, time_t start, time_t end) {
    if (!comp || !comp->comp)
        return false;
    struct icaltimetype ds;
    time_t dur = comp_duration(comp->comp, &ds);
    icalproperty *duep = find_prop(comp->comp, ICAL_DUE_PROPERTY);
    time_t due_t = duep ? tt_to_time(icalproperty_get_due(duep)) : 0;
    /* bare override or non-recurring: single anchor */
    if (find_prop(comp->comp, ICAL_RECURRENCEID_PROPERTY) ||
        !find_prop(comp->comp, ICAL_RRULE_PROPERTY)) {
        time_t base = icaltime_is_null_time(ds) ? 0 : tt_to_time(ds);
        return alarms_of(comp->comp, base, due_t, dur, start, end);
    }
    /* recurring: per-occurrence anchors (bound: occurrences starting
       before end+36h slack, since triggers are normally <= hours out,
       or beyond cap - a pragmatic windowed enumeration) */
    if (!comp->ical)
        return false;
    time_t bound = end != 0 ? end + (time_t)36 * 3600 : 0;
    occ_list_t occs = {0};
    int r = enumerate_occs(comp->ical, comp, bound, 4096, &occs);
    bool hit = false;
    if (r >= 0) {
        for (size_t i = 0; i < occs.n && !hit; i++) {
            time_t s, e;
            occ_interval(&occs.v[i], &s, &e);
            icalcomponent *src = occs.v[i].override ? occs.v[i].override->comp : comp->comp;
            hit = alarms_of(src, s, due_t, e - s, start, end);
        }
    }
    free(occs.v);
    return hit;
}

/* ---------------- text matching ---------------- */

static char fold_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static bool text_match_str(const char *hay, const char *needle, bool caseless, int match_type) {
    if (!hay || !needle)
        return false;
    size_t hl = strlen(hay), nl = strlen(needle);
    if (nl == 0)
        return true;
    switch (match_type) {
    case AD_TEXT_EQUALS: {
        if (hl != nl)
            return false;
        for (size_t i = 0; i < hl; i++) {
            char a = hay[i], b = needle[i];
            if (caseless) {
                a = fold_lower(a);
                b = fold_lower(b);
            }
            if (a != b)
                return false;
        }
        return true;
    }
    case AD_TEXT_STARTSWITH: {
        if (hl < nl)
            return false;
        for (size_t i = 0; i < nl; i++) {
            char a = hay[i], b = needle[i];
            if (caseless) {
                a = fold_lower(a);
                b = fold_lower(b);
            }
            if (a != b)
                return false;
        }
        return true;
    }
    case AD_TEXT_ENDSWITH: {
        if (hl < nl)
            return false;
        const char *h = hay + (hl - nl);
        for (size_t i = 0; i < nl; i++) {
            char a = h[i], b = needle[i];
            if (caseless) {
                a = fold_lower(a);
                b = fold_lower(b);
            }
            if (a != b)
                return false;
        }
        return true;
    }
    default: /* contains */
        if (nl > hl)
            return false;
        if (!caseless)
            return strstr(hay, needle) != NULL;
        for (size_t i = 0; i + nl <= hl; i++) {
            size_t kk = 0;
            while (kk < nl && fold_lower(hay[i + kk]) == fold_lower(needle[kk]))
                kk++;
            if (kk == nl)
                return true;
        }
        return false;
    }
}

static bool text_matches_in_comp(icalcomponent *comp, const char *propname, const char *needle,
                                 bool caseless, int match_type, bool alarms_too) {
    for (icalproperty *p = icalcomponent_get_first_property(comp, ICAL_ANY_PROPERTY); p;
         p = icalcomponent_get_next_property(comp, ICAL_ANY_PROPERTY)) {
        const char *pname = icalproperty_kind_to_string(icalproperty_isa(p));
        if (!pname)
            continue;
        if (propname && *propname && strcasecmp(pname, propname) != 0)
            continue;
        const char *v = icalproperty_get_value_as_string(p);
        if (v && text_match_str(v, needle, caseless, match_type))
            return true;
    }
    if (alarms_too) {
        for (icalcomponent *al = icalcomponent_get_first_component(comp, ICAL_VALARM_COMPONENT); al;
             al = icalcomponent_get_next_component(comp, ICAL_VALARM_COMPONENT))
            if (text_matches_in_comp(al, propname, needle, caseless, match_type, false))
                return true;
    }
    return false;
}

bool ad_ical_comp_text_matches(const ad_ical_comp_t *comp, const char *propname, const char *needle,
                               bool caseless, int match_type) {
    if (!comp || !comp->comp)
        return false;
    return text_matches_in_comp(comp->comp, propname, needle, caseless, match_type, true);
}

static bool param_value_matches(icalproperty *p, const char *param, const char *needle,
                                bool caseless, int match_type) {
    for (icalparameter *pa = icalproperty_get_first_parameter(p, ICAL_ANY_PARAMETER); pa;
         pa = icalproperty_get_next_parameter(p, ICAL_ANY_PARAMETER)) {
        const char *pk = icalparameter_kind_to_string(icalparameter_isa(pa));
        if (!pk || strcasecmp(pk, param) != 0)
            continue;
        if (!needle)
            return true;
        char *s = icalparameter_as_ical_string_r(pa);
        if (!s)
            continue;
        const char *eq = strchr(s, '=');
        bool hit = text_match_str(eq ? eq + 1 : s, needle, caseless, match_type);
        free(s);
        if (hit)
            return true;
    }
    return false;
}

bool ad_ical_comp_prop_defined(const ad_ical_comp_t *comp, const char *pname, const char *param) {
    if (!comp || !comp->comp)
        return false;
    for (icalproperty *p = icalcomponent_get_first_property(comp->comp, ICAL_ANY_PROPERTY); p;
         p = icalcomponent_get_next_property(comp->comp, ICAL_ANY_PROPERTY)) {
        const char *pn = icalproperty_kind_to_string(icalproperty_isa(p));
        if (!pn)
            continue;
        if (pname && *pname && strcasecmp(pn, pname) != 0)
            continue;
        if (param && !param_value_matches(p, param, NULL, true, AD_TEXT_CONTAINS))
            continue;
        return true;
    }
    return false;
}

bool ad_ical_comp_param_matches(const ad_ical_comp_t *comp, const char *pname, const char *param,
                                const char *needle, bool caseless, int match_type) {
    if (!comp || !comp->comp || !param)
        return false;
    for (icalproperty *p = icalcomponent_get_first_property(comp->comp, ICAL_ANY_PROPERTY); p;
         p = icalcomponent_get_next_property(comp->comp, ICAL_ANY_PROPERTY)) {
        const char *pn = icalproperty_kind_to_string(icalproperty_isa(p));
        if (!pn)
            continue;
        if (pname && *pname && strcasecmp(pn, pname) != 0)
            continue;
        if (param_value_matches(p, param, needle, caseless, match_type))
            return true;
    }
    return false;
}

/* ---------------- expand ---------------- */

int ad_ical_expand(const ad_ical_t *ical, time_t start, time_t end, size_t max_occurrences,
                   char **out_ical) {
    if (!ical || !ical->root || !out_ical)
        return -1;
    *out_ical = NULL;
    icalcomponent *out_root = icalcomponent_new_clone(ical->root);
    if (!out_root)
        return -1;
    /* strip all scheduling components (keep VTIMEZONE) */
    for (;;) {
        bool removed = false;
        icalcomponent *c = icalcomponent_get_first_component(out_root, ICAL_ANY_COMPONENT);
        while (c) {
            icalcomponent *next = icalcomponent_get_next_component(out_root, ICAL_ANY_COMPONENT);
            if (icalcomponent_isa(c) != ICAL_VTIMEZONE_COMPONENT) {
                icalcomponent_remove_component(out_root, c);
                icalcomponent_free(c);
                removed = true;
            }
            c = next;
        }
        if (!removed)
            break;
    }

    size_t total = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < ad_ical_ncomponents(ical); i++) {
            const ad_ical_comp_t *comp = ad_ical_component(ical, i);
            bool is_override = find_prop(comp->comp, ICAL_RECURRENCEID_PROPERTY) != NULL;
            if ((pass == 0) == is_override)
                continue;
            if (pass == 1) {
                /* orphan override (no master in resource): include if
                   it overlaps the window.  An override whose master is
                   in this resource was already emitted by pass 0 via
                   RECURRENCE-ID substitution. */
                bool has_master = false;
                {
                    const char *ouid = prop_text(comp->comp, ICAL_UID_PROPERTY);
                    if (ouid) {
                        for (size_t j = 0; j < ad_ical_ncomponents(ical); j++) {
                            const ad_ical_comp_t *sib = ad_ical_component(ical, j);
                            if (sib->comp == comp->comp)
                                continue;
                            if (find_prop(sib->comp, ICAL_RECURRENCEID_PROPERTY))
                                continue;
                            const char *suid = prop_text(sib->comp, ICAL_UID_PROPERTY);
                            if (suid && strcmp(suid, ouid) == 0) {
                                has_master = true;
                                break;
                            }
                        }
                    }
                }
                if (has_master)
                    continue;
                struct icaltimetype ds;
                time_t dur = comp_duration(comp->comp, &ds);
                if (icaltime_is_null_time(ds))
                    continue;
                time_t s = tt_to_time(ds);
                if (!interval_overlaps(s, s + dur, start, end))
                    continue;
                if (++total > max_occurrences) {
                    icalcomponent_free(out_root);
                    return 1;
                }
                icalcomponent *clone = icalcomponent_new_clone(comp->comp);
                if (!clone) {
                    icalcomponent_free(out_root);
                    return -1;
                }
                icalcomponent_add_component(out_root, clone);
                continue;
            }
            occ_list_t occs = {0};
            size_t cap = max_occurrences + 1;
            int r = enumerate_occs(ical, comp, end, cap, &occs);
            if (r < 0) {
                free(occs.v);
                icalcomponent_free(out_root);
                return -1;
            }
            const icaltimezone *zone = comp_zone(comp->comp);
            struct icaltimetype odt0;
            comp_duration(comp->comp, &odt0);
            for (size_t kk = 0; kk < occs.n; kk++) {
                time_t s, e;
                occ_interval(&occs.v[kk], &s, &e);
                if (!interval_overlaps(s, e, start, end))
                    continue;
                if (++total > max_occurrences) {
                    free(occs.v);
                    icalcomponent_free(out_root);
                    return 1;
                }
                const ad_ical_comp_t *src = occs.v[kk].override ? occs.v[kk].override : comp;
                icalcomponent *clone = icalcomponent_new_clone(src->comp);
                if (!clone) {
                    free(occs.v);
                    icalcomponent_free(out_root);
                    return -1;
                }
                if (!occs.v[kk].override) {
                    struct icaltimetype upd =
                        icaltime_from_timet_with_zone(occs.v[kk].start, odt0.is_date, zone);
                    if (odt0.is_date) {
                        upd.is_date = 1;
                        upd.hour = upd.minute = upd.second = 0;
                    }
                    icalproperty *ridp = icalproperty_new_recurrenceid(upd);
                    icalcomponent_add_property(clone, ridp);
                    icalproperty *dsp = find_prop(clone, ICAL_DTSTART_PROPERTY);
                    if (dsp)
                        icalproperty_set_dtstart(dsp, upd);
                    icalproperty *dep = find_prop(clone, ICAL_DTEND_PROPERTY);
                    if (dep) {
                        struct icaltimetype oe =
                            icaltime_from_timet_with_zone(occs.v[kk].end, odt0.is_date, zone);
                        if (odt0.is_date) {
                            oe.is_date = 1;
                            oe.hour = oe.minute = oe.second = 0;
                        }
                        icalproperty_set_dtend(dep, oe);
                    }
                }
                icalcomponent_add_component(out_root, clone);
            }
            free(occs.v);
        }
    }
    char *s = icalcomponent_as_ical_string_r(out_root);
    icalcomponent_free(out_root);
    if (!s)
        return -1;
    *out_ical = s;
    return 0;
}

/* ---------------- scheduling mutation helpers (RFC 6638) ---------------- */

size_t ad_ical_nrequeststatus(const ad_ical_t *ical) {
    if (!ical || !ical->root)
        return 0;
    size_t n = 0;
    for (icalproperty *p =
             icalcomponent_get_first_property(ical->root, ICAL_REQUESTSTATUS_PROPERTY);
         p; p = icalcomponent_get_next_property(ical->root, ICAL_REQUESTSTATUS_PROPERTY))
        n++;
    return n;
}

bool ad_ical_requeststatus(const ad_ical_t *ical, size_t index, ad_ical_reqstatus_t *out) {
    if (!ical || !ical->root || !out)
        return false;
    size_t i = 0;
    for (icalproperty *p =
             icalcomponent_get_first_property(ical->root, ICAL_REQUESTSTATUS_PROPERTY);
         p; p = icalcomponent_get_next_property(ical->root, ICAL_REQUESTSTATUS_PROPERTY), i++) {
        if (i != index)
            continue;
        struct icalreqstattype rs = icalproperty_get_requeststatus(p);
        out->code = icalproperty_get_value_as_string(p);
        out->desc = rs.desc;
        return true;
    }
    return false;
}

const char *ad_ical_comp_schedule_agent(const ad_ical_comp_t *comp) {
    if (!comp || !comp->comp)
        return "SERVER";
    icalproperty *org = find_prop(comp->comp, ICAL_ORGANIZER_PROPERTY);
    if (!org)
        return "SERVER";
    const char *v = icalproperty_get_parameter_as_string(org, "SCHEDULE-AGENT");
    return v && v[0] ? v : "SERVER";
}

bool ad_ical_comp_range(const ad_ical_comp_t *comp, time_t *start_out, time_t *end_out) {
    if (!comp || !comp->comp || !start_out || !end_out)
        return false;
    struct icaltimetype ds;
    time_t dur = comp_duration(comp->comp, &ds);
    if (icaltime_is_null_time(ds))
        return false;
    time_t s = tt_to_time(ds);
    *start_out = s;
    *end_out = s + dur;
    return true;
}

char *ad_ical_serialize(const ad_ical_t *ical) {
    if (!ical || !ical->root)
        return NULL;
    return icalcomponent_as_ical_string_r(ical->root);
}

static bool set_param_on_prop(icalproperty *prop, icalparameter_kind kind, const char *name,
                              icalparameter *param) {
    icalproperty_remove_parameter_by_kind(prop, kind);
    (void)name;
    if (!param)
        return true;
    icalproperty_add_parameter(prop, param);
    return true;
}

static bool set_schedstatus_on_prop(icalproperty *prop, const char *status) {
    icalproperty_remove_parameter_by_kind(prop, ICAL_SCHEDULESTATUS_PARAMETER);
    icalproperty_remove_parameter_by_name(prop, "SCHEDULE-STATUS");
    if (!status || !status[0])
        return true;
    icalparameter *pa = icalparameter_new_schedulestatus(status);
    if (!pa)
        return false;
    icalproperty_add_parameter(prop, pa);
    return true;
}

bool ad_ical_comp_set_attendee_schedule_status(const ad_ical_comp_t *comp, const char *address,
                                               const char *status) {
    if (!comp || !comp->comp || !address)
        return false;
    for (icalproperty *p = icalcomponent_get_first_property(comp->comp, ICAL_ATTENDEE_PROPERTY); p;
         p = icalcomponent_get_next_property(comp->comp, ICAL_ATTENDEE_PROPERTY)) {
        const char *v = icalproperty_get_value_as_string(p);
        if (v && strcasecmp(v, address) == 0)
            return set_schedstatus_on_prop(p, status);
    }
    return false;
}

bool ad_ical_comp_set_organizer_schedule_status(const ad_ical_comp_t *comp, const char *status) {
    if (!comp || !comp->comp)
        return false;
    icalproperty *org = find_prop(comp->comp, ICAL_ORGANIZER_PROPERTY);
    if (!org)
        return false;
    return set_schedstatus_on_prop(org, status);
}

bool ad_ical_comp_set_attendee_partstat(const ad_ical_comp_t *comp, const char *address,
                                        const char *partstat) {
    if (!comp || !comp->comp || !address)
        return false;
    for (icalproperty *p = icalcomponent_get_first_property(comp->comp, ICAL_ATTENDEE_PROPERTY); p;
         p = icalcomponent_get_next_property(comp->comp, ICAL_ATTENDEE_PROPERTY)) {
        const char *v = icalproperty_get_value_as_string(p);
        if (!v || strcasecmp(v, address) != 0)
            continue;
        if (!partstat || !partstat[0]) {
            icalproperty_remove_parameter_by_kind(p, ICAL_PARTSTAT_PARAMETER);
            icalproperty_remove_parameter_by_name(p, "PARTSTAT");
            return true;
        }
        /* libical's partstat enum covers the RFC 5545 values. Map by
           the textual value; unknown values are stored as an X
           parameter so the round trip keeps the client's spelling. */
        icalparameter_partstat ps = ICAL_PARTSTAT_X;
        if (strcasecmp(partstat, "NEEDS-ACTION") == 0)
            ps = ICAL_PARTSTAT_NEEDSACTION;
        else if (strcasecmp(partstat, "ACCEPTED") == 0)
            ps = ICAL_PARTSTAT_ACCEPTED;
        else if (strcasecmp(partstat, "DECLINED") == 0)
            ps = ICAL_PARTSTAT_DECLINED;
        else if (strcasecmp(partstat, "TENTATIVE") == 0)
            ps = ICAL_PARTSTAT_TENTATIVE;
        else if (strcasecmp(partstat, "DELEGATED") == 0)
            ps = ICAL_PARTSTAT_DELEGATED;
        else if (strcasecmp(partstat, "COMPLETED") == 0)
            ps = ICAL_PARTSTAT_COMPLETED;
        else if (strcasecmp(partstat, "IN-PROCESS") == 0)
            ps = ICAL_PARTSTAT_INPROCESS;
        else if (strcasecmp(partstat, "FAILED") == 0)
            ps = ICAL_PARTSTAT_FAILED;
        if (ps != ICAL_PARTSTAT_X) {
            icalparameter *pa = icalparameter_new_partstat(ps);
            if (!pa)
                return false;
            return set_param_on_prop(p, ICAL_PARTSTAT_PARAMETER, "PARTSTAT", pa);
        }
        /* Unknown value: remove the typed parameter and write the
           literal X-PARTSTAT form via a from-string parameter. */
        icalproperty_remove_parameter_by_kind(p, ICAL_PARTSTAT_PARAMETER);
        icalproperty_remove_parameter_by_name(p, "PARTSTAT");
        {
            ad_buf_t b;
            ad_buf_init(&b);
            ad_buf_append_str(&b, "PARTSTAT=");
            ad_buf_append_str(&b, partstat);
            icalparameter *pa = b.data ? icalparameter_new_from_string(b.data) : NULL;
            ad_buf_free(&b);
            if (!pa)
                return false;
            icalproperty_add_parameter(p, pa);
        }
        return true;
    }
    return false;
}

int ad_ical_comp_freebusy(const ad_ical_comp_t *comp, time_t start, time_t end, ad_buf_t *out) {
    if (!comp || !comp->comp || !out)
        return -1;
    const ad_ical_comp_t *master = comp;
    icalcomponent *c = comp->comp;
    const char *kind = ad_ical_comp_kind(comp);
    if (strcmp(kind, "VEVENT") != 0)
        return 0;
    if (find_prop(c, ICAL_RECURRENCEID_PROPERTY))
        return 0; /* overrides arrive via their master's enumeration */
    const char *transp = prop_text(c, ICAL_TRANSP_PROPERTY);
    if (transp && strcasecmp(transp, "TRANSPARENT") == 0)
        return 0;
    struct icaltimetype ds;
    comp_duration(c, &ds);
    if (icaltime_is_null_time(ds))
        return 0;
    if (!comp->ical)
        return -1;
    occ_list_t occs = {0};
    int r = enumerate_occs(comp->ical, master, end, 100000, &occs);
    if (r < 0) {
        free(occs.v);
        return -1;
    }
    for (size_t i = 0; i < occs.n; i++) {
        time_t s, e;
        occ_interval(&occs.v[i], &s, &e);
        if (e <= s || !interval_overlaps(s, e, start, end))
            continue;
        if (start != 0 && s < start)
            s = start;
        if (end != 0 && e > end)
            e = end;
        if (e <= s)
            continue;
        char l1[32], l2[32];
        struct icaltimetype a =
            icaltime_from_timet_with_zone(s, 0, icaltimezone_get_utc_timezone());
        struct icaltimetype b =
            icaltime_from_timet_with_zone(e, 0, icaltimezone_get_utc_timezone());
        snprintf(l1, sizeof(l1), "%04d%02d%02dT%02d%02d%02dZ", a.year, a.month, a.day, a.hour,
                 a.minute, a.second);
        snprintf(l2, sizeof(l2), "%04d%02d%02dT%02d%02d%02dZ", b.year, b.month, b.day, b.hour,
                 b.minute, b.second);
        ad_buf_append_str(out, l1);
        ad_buf_append_str(out, "/");
        ad_buf_append_str(out, l2);
        ad_buf_append_str(out, "\r\n");
    }
    free(occs.v);
    return 0;
}
