#define _POSIX_C_SOURCE 200809L
#include "alldav/xml.h"
#include <string.h>

void ad_xmlw_init(ad_xmlw_t *w, ad_buf_t *buf) {
    w->buf = buf;
    w->err = 0;
}

static int wput(ad_xmlw_t *w, const char *s, size_t n) {
    if (w->err)
        return -1;
    if (ad_buf_append(w->buf, s, n) != 0) {
        w->err = 1;
        return -1;
    }
    return 0;
}

int ad_xmlw_raw(ad_xmlw_t *w, const char *s) { return wput(w, s, strlen(s)); }

int ad_xmlw_text(ad_xmlw_t *w, const char *s) {
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '&':
            if (wput(w, "&amp;", 5))
                return -1;
            break;
        case '<':
            if (wput(w, "&lt;", 4))
                return -1;
            break;
        case '>':
            if (wput(w, "&gt;", 4))
                return -1;
            break;
        default:
            if (ad_buf_append_char(w->buf, *p) != 0) {
                w->err = 1;
                return -1;
            }
            break;
        }
    }
    return 0;
}

int ad_xmlw_attr(ad_xmlw_t *w, const char *s) {
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '&':
            if (wput(w, "&amp;", 5))
                return -1;
            break;
        case '<':
            if (wput(w, "&lt;", 4))
                return -1;
            break;
        case '>':
            if (wput(w, "&gt;", 4))
                return -1;
            break;
        case '"':
            if (wput(w, "&quot;", 6))
                return -1;
            break;
        case '\'':
            if (wput(w, "&apos;", 6))
                return -1;
            break;
        case '\t':
            if (wput(w, "&#9;", 4))
                return -1;
            break;
        case '\n':
            if (wput(w, "&#10;", 5))
                return -1;
            break;
        case '\r':
            if (wput(w, "&#13;", 5))
                return -1;
            break;
        default:
            if (ad_buf_append_char(w->buf, *p) != 0) {
                w->err = 1;
                return -1;
            }
            break;
        }
    }
    return 0;
}

static int write_attrs(ad_xmlw_t *w, const char *const *attrs) {
    if (!attrs)
        return 0;
    for (size_t i = 0; attrs[i]; i += 2) {
        if (wput(w, " ", 1))
            return -1;
        if (wput(w, attrs[i], strlen(attrs[i])))
            return -1;
        if (wput(w, "=\"", 2))
            return -1;
        if (ad_xmlw_attr(w, attrs[i + 1] ? attrs[i + 1] : ""))
            return -1;
        if (wput(w, "\"", 1))
            return -1;
        /* A lone trailing key ({"k", NULL}) consumed the terminator
           as its missing value; stepping by 2 would read past it. */
        if (!attrs[i + 1])
            break;
    }
    return 0;
}

int ad_xmlw_element_open(ad_xmlw_t *w, const char *qname, const char *const *attrs) {
    if (wput(w, "<", 1))
        return -1;
    if (wput(w, qname, strlen(qname)))
        return -1;
    if (write_attrs(w, attrs))
        return -1;
    return wput(w, ">", 1);
}

int ad_xmlw_element_close(ad_xmlw_t *w, const char *qname) {
    if (wput(w, "</", 2))
        return -1;
    if (wput(w, qname, strlen(qname)))
        return -1;
    return wput(w, ">", 1);
}

int ad_xmlw_element_empty(ad_xmlw_t *w, const char *qname, const char *const *attrs) {
    if (wput(w, "<", 1))
        return -1;
    if (wput(w, qname, strlen(qname)))
        return -1;
    if (write_attrs(w, attrs))
        return -1;
    return wput(w, "/>", 2);
}

int ad_xmlw_done(ad_xmlw_t *w) { return w->err ? -1 : 0; }
