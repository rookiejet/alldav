/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (explicit_bzero, ...).  Leave feature
 * macros unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
/*
 * alldav-admin - credential and store administration (DESIGN Sec. 11/12).
 *
 *   alldav-admin --store-dir DIR app-password add <user> <label>
 *   alldav-admin --store-dir DIR app-password revoke <user> <id>
 *   alldav-admin --store-dir DIR app-password list <user>
 *
 * `add` generates a fresh app password, prints it exactly once, and
 * stores only its Argon2id hash. The plaintext is never written to
 * disk and cannot be recovered later; revoke and re-add to rotate.
 * The label is the device/product name the credential is for
 * (for example "nextcloud-desktop"), shown in `list` output.
 *
 * Public links (DESIGN Sec. 10) live in the same store dir:
 *
 *   alldav-admin --store-dir DIR public-link add <user> <path> [--rw] [--expires <epoch>] [--name
 * <label>] [--password <pw>] alldav-admin --store-dir DIR public-link revoke <user> <id>
 *   alldav-admin --store-dir DIR public-link list <user>
 *
 * Full-text search index (per-store FTS5 under
 * {root}/.alldav.d/search/, maintained automatically on
 * writes; rebuild reconciles drift):
 *
 *   alldav-admin search-index rebuild --root DIR
 *   alldav-admin search-index status --root DIR
 *
 * `add` mints a grant and prints the token-bearing URL path once;
 * the token is stored (it is the capability the URL carries, like
 * a session cookie value), and revoke drops the record.
 */
#include "alldav/auth.h"
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *out) {
    fprintf(out, "usage: alldav-admin --store-dir DIR <command> ...\n"
                 "  app-password add <user> <label>\n"
                 "  app-password revoke <user> <id>\n"
                 "  app-password list <user>\n"
                 "  public-link add <user> <path> [--rw] [--expires <epoch>] [--name <label>] "
                 "[--password <pw>]\n"
                 "  public-link revoke <user> <id>\n"
                 "  public-link list <user>\n"
                 "  search-index rebuild --root DIR\n"
                 "  search-index status --root DIR\n");
}

/* ---- public-link administration (DESIGN Sec. 10) ---- */

static int public_link_main(const char *store_dir, int argc, char **argv, int i) {
    if (i >= argc) {
        usage(stderr);
        return 2;
    }
    const char *sub = argv[i++];
    if (strcmp(sub, "add") == 0) {
        if (i + 1 >= argc) {
            usage(stderr);
            return 2;
        }
        const char *user = argv[i];
        const char *path = argv[i + 1];
        i += 2;
        const char *perms = "r";
        const char *name = NULL;
        const char *password = NULL;
        int64_t expiry = 0;
        for (; i < argc; i++) {
            if (strcmp(argv[i], "--rw") == 0) {
                perms = "rw";
            } else if (strcmp(argv[i], "--expires") == 0 && i + 1 < argc) {
                expiry = (int64_t)strtoll(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
                name = argv[++i];
            } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
                password = argv[++i];
            } else {
                usage(stderr);
                return 2;
            }
        }
        dav_nc_public_link_t link;
        int rc =
            dav_nextcloud_public_add(store_dir, user, path, perms, expiry, name, password, &link);
        if (rc != DAV_NC_PUB_OK) {
            fprintf(stderr, "alldav-admin: public-link add failed (err %d)\n", rc);
            return 1;
        }
        printf("id: %s\n", link.id);
        printf("token: %s\n", link.token);
        printf("url: /public.php/dav/files/%s\n", link.token);
        printf("path: %s\n", link.path);
        printf("permissions: %s\n", link.permissions);
        printf("password: %s\n", dav_nextcloud_public_link_protected(&link) ? "set" : "none");
        dav_nextcloud_public_link_free(&link);
        return 0;
    }
    if (strcmp(sub, "revoke") == 0) {
        if (i + 1 >= argc) {
            usage(stderr);
            return 2;
        }
        int rc = dav_nextcloud_public_revoke(store_dir, argv[i], argv[i + 1]);
        if (rc == DAV_NC_PUB_ERR_NOTFOUND) {
            fprintf(stderr, "alldav-admin: no such public link\n");
            return 1;
        }
        if (rc != DAV_NC_PUB_OK) {
            fprintf(stderr, "alldav-admin: public-link revoke failed (err %d)\n", rc);
            return 1;
        }
        printf("revoked\n");
        return 0;
    }
    if (strcmp(sub, "list") == 0) {
        if (i >= argc) {
            usage(stderr);
            return 2;
        }
        dav_nc_public_link_t *links = NULL;
        size_t n = 0;
        int rc = dav_nextcloud_public_list(store_dir, argv[i], &links, &n);
        if (rc != DAV_NC_PUB_OK) {
            fprintf(stderr, "alldav-admin: public-link list failed (err %d)\n", rc);
            return 1;
        }
        for (size_t k = 0; k < n; k++) {
            printf("%s\t%s\t%s\t%s\tcreated=%lld\texpiry=%lld\n", links[k].id, links[k].token,
                   links[k].path, links[k].permissions, (long long)links[k].created,
                   (long long)links[k].expiry);
        }
        dav_nextcloud_public_links_free(links, n);
        return 0;
    }
    usage(stderr);
    return 2;
}

/* ---- full-text search index (per-store FTS5) ---- */

static int search_index_main(int argc, char **argv, int i) {
    /* i points just past "search-index"; --root may appear in
     * any trailing position (the global parser also accepts it
     * before the command and funnels it here) */
    const char *root = NULL;
    const char *sub = NULL;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc)
            root = argv[++i];
        else if (!sub && (strcmp(argv[i], "rebuild") == 0 || strcmp(argv[i], "status") == 0))
            sub = argv[i];
        else {
            usage(stderr);
            return 2;
        }
    }
    if (!root || !sub) {
        usage(stderr);
        return 2;
    }
    dav_err_t err = DAV_OK;
    dav_store_t *store = dav_store_open_fs(root, &err);
    if (!store) {
        fprintf(stderr, "alldav-admin: cannot open store %s (err %d)\n", root, (int)err);
        return 1;
    }
    const char *pdfenv = getenv("ALLDAV_SEARCH_PDFTOTEXT");
    dav_search_config_t scfg = {true, (pdfenv && pdfenv[0]) ? pdfenv : NULL, 16LL << 20, 1LL << 20,
                                10};
    dav_store_set_search_config(store, &scfg);
    int rc = 1;
    if (strcmp(sub, "rebuild") == 0) {
        long nidx = 0, nrem = 0;
        if (dav_search_index_rebuild(store, &nidx, &nrem) != 0) {
            fprintf(stderr, "alldav-admin: search index unavailable on %s (disabled or no FTS5)\n",
                    root);
        } else {
            printf("indexed: %ld\nremoved: %ld\n", nidx, nrem);
            rc = 0;
        }
    } else {
        bool ok = false;
        long n = dav_search_index_count(store, &ok);
        if (!ok) {
            fprintf(stderr, "alldav-admin: search index unavailable on %s (disabled or no FTS5)\n",
                    root);
        } else {
            bool okf = false;
            long free_pages = dav_search_index_freelist_pages(store, &okf);
            printf("documents: %ld\n", n);
            if (okf)
                printf("freelist_pages: %ld\n", free_pages);
            rc = 0;
        }
    }
    dav_store_close(store);
    return rc;
}

int main(int argc, char **argv) {
    const char *store_dir = NULL;
    const char *root_dir = NULL;
    int i = 1;
    while (i < argc && strncmp(argv[i], "--", 2) == 0) {
        if (strcmp(argv[i], "--store-dir") == 0 && i + 1 < argc) {
            store_dir = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root_dir = argv[i + 1];
            i += 2;
        } else {
            usage(stderr);
            return 2;
        }
    }
    if (i < argc && strcmp(argv[i], "search-index") == 0) {
        ++i;
        if (root_dir) {
            /* --root was given before the command: append it
             * to the handler's scan range */
            int nargc = argc + 2;
            char **nargv = malloc(sizeof(char *) * (size_t)nargc);
            if (!nargv)
                return 1;
            int n = 0;
            nargv[n++] = argv[0];
            for (int k = i; k < argc; k++)
                nargv[n++] = argv[k];
            nargv[n++] = (char *)"--root";
            nargv[n++] = (char *)root_dir;
            nargv[n] = NULL;
            int rc = search_index_main(n, nargv, 1);
            free(nargv);
            return rc;
        }
        return search_index_main(argc, argv, i);
    }
    if (!store_dir || i >= argc) {
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[i], "public-link") == 0) {
        ++i;
        return public_link_main(store_dir, argc, argv, i);
    }
    if (strcmp(argv[i], "app-password") != 0) {
        usage(stderr);
        return 2;
    }
    i++;
    if (i >= argc) {
        usage(stderr);
        return 2;
    }
    const char *sub = argv[i++];

    if (strcmp(sub, "add") == 0) {
        if (i + 1 >= argc) {
            usage(stderr);
            return 2;
        }
        const char *user = argv[i];
        const char *label = argv[i + 1];
        char password[44];
        if (ad_app_password_generate(password, sizeof(password)) != AD_AUTH_OK) {
            fprintf(stderr, "alldav-admin: password generation failed\n");
            return 1;
        }
        char *id = NULL;
        ad_auth_err_t e = ad_app_password_add(store_dir, user, label, password, &id);
        if (e != AD_AUTH_OK) {
            explicit_bzero(password, sizeof(password));
            fprintf(stderr, "alldav-admin: add failed (err %d)\n", (int)e);
            return 1;
        }
        /* Print the plaintext exactly once, to stdout, then wipe it.
         * Only the Argon2id hash persists; it cannot be reversed. */
        printf("id: %s\n", id);
        printf("app-password: %s\n", password);
        printf("label: %s\n", label);
        free(id);
        explicit_bzero(password, sizeof(password));
        return 0;
    }
    if (strcmp(sub, "revoke") == 0) {
        if (i + 1 >= argc) {
            usage(stderr);
            return 2;
        }
        ad_auth_err_t e = ad_app_password_revoke(store_dir, argv[i], argv[i + 1]);
        if (e == AD_AUTH_ERR_NOTFOUND) {
            fprintf(stderr, "alldav-admin: no such credential\n");
            return 1;
        }
        if (e != AD_AUTH_OK) {
            fprintf(stderr, "alldav-admin: revoke failed (err %d)\n", (int)e);
            return 1;
        }
        printf("revoked\n");
        return 0;
    }
    if (strcmp(sub, "list") == 0) {
        if (i >= argc) {
            usage(stderr);
            return 2;
        }
        ad_app_password_entry_t *entries = NULL;
        size_t n = 0;
        ad_auth_err_t e = ad_app_password_list(store_dir, argv[i], &entries, &n);
        if (e != AD_AUTH_OK) {
            fprintf(stderr, "alldav-admin: list failed (err %d)\n", (int)e);
            return 1;
        }
        for (size_t k = 0; k < n; k++) {
            printf("%s\t%s\tcreated=%ld\tlast_used=%ld\n", entries[k].id, entries[k].label,
                   entries[k].created, entries[k].last_used);
        }
        ad_app_password_entries_free(entries, n);
        return 0;
    }
    usage(stderr);
    return 2;
}
