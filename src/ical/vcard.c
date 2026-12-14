#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * Minimal vCard parser (RFC 6350/2426 subset) for CardDAV validation
 * and addressbook-query text matching. Line unfolding + property/group/
 * parameter splitting only; values stay in wire form (escapes kept), so
 * text-match operates on the raw unfolded text - sufficient for the
 * ASCII-dominated filters clients send, and documented as such.
 */
#include "alldav/ical.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static char *xstrndup2(const char *s, size_t n) {
    char *r = malloc(n + 1);
    if (!r)
        return NULL;
    memcpy(r, s, n);
    r[n] = '\0';
    return r;
}

static void upper_inplace(char *s) {
    for (; *s; s++)
        if (*s >= 'a' && *s <= 'z')
            *s = (char)(*s - 'a' + 'A');
}

static int push_param(ad_vcard_prop_t *p, const char *s, size_t n) {
    char **nv = realloc(p->params, (p->nparams + 1) * sizeof(char *));
    if (!nv)
        return -1;
    p->params = nv;
    p->params[p->nparams] = xstrndup2(s, n);
    if (!p->params[p->nparams])
        return -1;
    p->nparams++;
    return 0;
}

int ad_vcard_parse(const char *data, size_t len, ad_vcard_t *out) {
    if (!data || !out)
        return -1;
    memset(out, 0, sizeof(*out));
    /* unfold: join continuation lines (leading SP/HTAB), normalise CRLF */
    ad_buf_t flat;
    ad_buf_init(&flat);
    for (size_t i = 0; i < len; i++) {
        char ch = data[i];
        if (ch == '\r')
            continue;
        if (ch == '\n' && flat.len > 0 && flat.data[flat.len - 1] == '\n') {
            /* blank line: keep terminator */
        }
        ad_buf_append_char(&flat, ch);
    }
    if (!flat.data) {
        ad_buf_free(&flat);
        return -1;
    }
    /* second pass: unfold - a CRLF immediately followed by SP/HTAB is
       removed together with that single whitespace character */
    ad_buf_t joined;
    ad_buf_init(&joined);
    for (size_t i = 0; i < flat.len; i++) {
        char ch = flat.data[i];
        if (ch == '\n' && i + 1 < flat.len &&
            (flat.data[i + 1] == ' ' || flat.data[i + 1] == '\t') && joined.len > 0) {
            i++; /* also skip the fold marker */
            continue;
        }
        ad_buf_append_char(&joined, ch);
    }
    ad_buf_free(&flat);
    if (!joined.data) {
        ad_buf_free(&joined);
        return -1;
    }

    int saw_begin = 0, saw_end = 0;
    char *save = NULL;
    for (char *line = strtok_r(joined.data, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        /* trim trailing spaces */
        size_t ll = strlen(line);
        while (ll > 0 && (line[ll - 1] == ' ' || line[ll - 1] == '\t'))
            line[--ll] = '\0';
        if (ll == 0)
            continue;
        if (strcasecmp(line, "BEGIN:VCARD") == 0) {
            saw_begin = 1;
            continue;
        }
        if (strcasecmp(line, "END:VCARD") == 0) {
            saw_end = 1;
            continue;
        }
        if (!saw_begin)
            continue;
        /* property: [group.]name[;params]:value */
        char *colon = strchr(line, ':');
        char *semi = strchr(line, ';');
        char *val_start = colon ? colon + 1 : line + ll;
        char *name_end = (semi && (!colon || semi < colon)) ? semi : (colon ? colon : line + ll);
        const char *dot = NULL;
        for (char *q = line; q < name_end; q++)
            if (*q == '.')
                dot = q;
        ad_vcard_prop_t prop;
        memset(&prop, 0, sizeof(prop));
        if (dot) {
            prop.group = xstrndup2(line, (size_t)(dot - line));
            prop.name = xstrndup2(dot + 1, (size_t)(name_end - (dot + 1)));
        } else {
            prop.group = xstrndup2("", 0);
            prop.name = xstrndup2(line, (size_t)(name_end - line));
        }
        prop.value = xstrndup2(val_start, strlen(val_start));
        if (!prop.group || !prop.name || !prop.value)
            goto oom;
        upper_inplace(prop.name);
        /* params between first ';' and ':' */
        if (semi && colon && semi < colon) {
            char *pp = semi + 1;
            while (pp < colon) {
                char *end = pp;
                while (end < colon && *end != ';')
                    end++;
                if (push_param(&prop, pp, (size_t)(end - pp)) != 0)
                    goto oom_prop;
                pp = end + 1;
            }
        }
        {
            ad_vcard_prop_t *nv = realloc(out->props, (out->nprops + 1) * sizeof(*nv));
            if (!nv)
                goto oom_prop;
            out->props = nv;
            out->props[out->nprops++] = prop;
        }
        continue;
    oom_prop:
        free(prop.group);
        free(prop.name);
        free(prop.value);
        for (size_t i = 0; i < prop.nparams; i++)
            free(prop.params[i]);
        free(prop.params);
    oom:
        ad_vcard_free(out);
        ad_buf_free(&joined);
        return -1;
    }
    ad_buf_free(&joined);
    if (!saw_begin || !saw_end) {
        ad_vcard_free(out);
        return -1;
    }
    return 0;
}

void ad_vcard_free(ad_vcard_t *card) {
    if (!card)
        return;
    for (size_t i = 0; i < card->nprops; i++) {
        ad_vcard_prop_t *p = &card->props[i];
        free(p->group);
        free(p->name);
        free(p->value);
        for (size_t k = 0; k < p->nparams; k++)
            free(p->params[k]);
        free(p->params);
    }
    free(card->props);
    memset(card, 0, sizeof(*card));
}

const char *ad_vcard_first(const ad_vcard_t *card, const char *name) {
    if (!card || !name)
        return NULL;
    for (size_t i = 0; i < card->nprops; i++)
        if (strcasecmp(card->props[i].name, name) == 0)
            return card->props[i].value;
    return NULL;
}

static char fold_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static bool vm_match(const char *hay, const char *needle, bool caseless, int match_type) {
    if (!hay || !needle)
        return false;
    size_t hl = strlen(hay), nl = strlen(needle);
    if (nl == 0)
        return true;
    switch (match_type) {
    case 1: /* equals */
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
    case 2: /* startswith */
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
    case 3: /* endswith */
        if (hl < nl)
            return false;
        for (size_t i = 0; i < nl; i++) {
            char a = hay[hl - nl + i], b = needle[i];
            if (caseless) {
                a = fold_lower(a);
                b = fold_lower(b);
            }
            if (a != b)
                return false;
        }
        return true;
    default:
        if (nl > hl)
            return false;
        if (!caseless)
            return strstr(hay, needle) != NULL;
        for (size_t i = 0; i + nl <= hl; i++) {
            size_t k = 0;
            while (k < nl && fold_lower(hay[i + k]) == fold_lower(needle[k]))
                k++;
            if (k == nl)
                return true;
        }
        return false;
    }
}

bool ad_vcard_text_matches(const ad_vcard_t *card, const char *pname, const char *needle,
                           bool caseless, int match_type) {
    if (!card)
        return false;
    for (size_t i = 0; i < card->nprops; i++) {
        if (pname && *pname && strcasecmp(card->props[i].name, pname) != 0)
            continue;
        if (vm_match(card->props[i].value, needle, caseless, match_type))
            return true;
    }
    return false;
}

static bool param_present(const ad_vcard_prop_t *p, const char *param, const char *needle,
                          bool caseless, int match_type) {
    for (size_t i = 0; i < p->nparams; i++) {
        const char *s = p->params[i];
        const char *eq = strchr(s, '=');
        size_t nl = eq ? (size_t)(eq - s) : strlen(s);
        if (strlen(param) != nl || strncasecmp(s, param, nl) != 0)
            continue;
        if (!needle)
            return true;
        if (vm_match(eq ? eq + 1 : "", needle, caseless, match_type))
            return true;
    }
    return false;
}

bool ad_vcard_prop_defined(const ad_vcard_t *card, const char *pname, const char *param) {
    if (!card)
        return false;
    for (size_t i = 0; i < card->nprops; i++) {
        if (pname && *pname && strcasecmp(card->props[i].name, pname) != 0)
            continue;
        if (param && !param_present(&card->props[i], param, NULL, true, 0))
            continue;
        return true;
    }
    return false;
}

bool ad_vcard_param_matches(const ad_vcard_t *card, const char *pname, const char *param,
                            const char *needle, bool caseless, int match_type) {
    if (!card || !param)
        return false;
    for (size_t i = 0; i < card->nprops; i++) {
        if (pname && *pname && strcasecmp(card->props[i].name, pname) != 0)
            continue;
        if (param_present(&card->props[i], param, needle, caseless, match_type))
            return true;
    }
    return false;
}
