#ifndef ALLDAV_XML_H
#define ALLDAV_XML_H

#include "alldav/util.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Capped XML request parser + escaping writer.
 *
 * Security posture (DESIGN Sec. 13): the accepted grammar is a strict subset -
 * elements, attributes, text, predefined entities (&amp; &lt; &gt; &quot;
 * &apos;) and numeric character references. DOCTYPE, processing
 * instructions (except the XML declaration), CDATA, and any other
 * entity reference are parse errors; comments ("<!-- ... -->")
 * are accepted and discarded. There is no DTD machinery at
 * all, so XXE / billion-laughs are impossible by construction.
 *
 * Limits are enforced during the scan (not after): max depth, max nodes,
 * max text bytes per node/attribute, max total input size.
 */

#define AD_XML_MAX_DEPTH 32
#define AD_XML_MAX_NODES 10000
#define AD_XML_MAX_TEXT ((size_t)1024 * 1024)
#define AD_XML_MAX_INPUT ((size_t)4 * 1024 * 1024)

typedef struct ad_xml_node ad_xml_node_t;

struct ad_xml_node {
    char *qname;  /* qualified name as written, e.g. "D:propfind" */
    char *local;  /* local part after ':' (points into qname) */
    char *ns_uri; /* resolved namespace URI or "" (owned) */
    ad_xml_node_t *parent;
    ad_xml_node_t *first_child;
    ad_xml_node_t *last_child;
    ad_xml_node_t *next_sibling;
    char *text; /* concatenated character data, or NULL */
    /* attributes (parallel arrays, count = nattr) */
    char **attr_qname;
    char **attr_value;
    size_t nattr;
};

typedef struct {
    ad_xml_node_t *root;
    size_t nnodes;
    /* arena of all allocations owned by the tree */
    void **allocs;
    size_t nallocs, alloccap;
} ad_xml_tree_t;

typedef struct {
    size_t max_depth;
    size_t max_nodes;
    size_t max_text;
    size_t max_input;
} ad_xml_limits_t;

extern const ad_xml_limits_t ad_xml_limits_default;

/*
 * Parse a complete XML document. Returns 0 on success (*out owns the tree,
 * free with ad_xml_free), -1 on parse/limit error, -2 on OOM.
 * On error, *err_pos (if non-NULL) receives the byte offset of the failure.
 */
int ad_xml_parse(const char *data, size_t len, const ad_xml_limits_t *lim, ad_xml_tree_t *out,
                 size_t *err_pos);
void ad_xml_free(ad_xml_tree_t *t);

/* Find first direct child with local name == local (any ns) or NULL. */
ad_xml_node_t *ad_xml_child(const ad_xml_node_t *n, const char *local);
/* Find first direct child with ns_uri and local name. */
ad_xml_node_t *ad_xml_child_ns(const ad_xml_node_t *n, const char *ns_uri, const char *local);
/* Node text ("" if none). */
const char *ad_xml_text(const ad_xml_node_t *n);
/* Attribute by qualified name or NULL. */
const char *ad_xml_attr(const ad_xml_node_t *n, const char *qname);
/* Iterate children via first_child/next_sibling. */

/* --- Writer: builds XML into a caller buffer with correct escaping --- */

typedef struct {
    ad_buf_t *buf;
    int err; /* sticky OOM flag */
} ad_xmlw_t;

void ad_xmlw_init(ad_xmlw_t *w, ad_buf_t *buf);
int ad_xmlw_raw(ad_xmlw_t *w, const char *s);
int ad_xmlw_text(ad_xmlw_t *w, const char *s); /* escapes & < > */
int ad_xmlw_attr(ad_xmlw_t *w, const char *s); /* escapes & < > " ' \t \n \r */
/* Write <name attr="v" ...> quoting each value. attrs are pairs, NULL-terminated key ends. */
int ad_xmlw_element_open(ad_xmlw_t *w, const char *qname,
                         const char *const *attrs /* k,v,k,v,...,NULL */);
int ad_xmlw_element_close(ad_xmlw_t *w, const char *qname);
int ad_xmlw_element_empty(ad_xmlw_t *w, const char *qname, const char *const *attrs);
int ad_xmlw_done(ad_xmlw_t *w); /* 0 ok, -1 if any write failed */

#endif /* ALLDAV_XML_H */
