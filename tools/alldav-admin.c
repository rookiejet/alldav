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
 */
#include "alldav/auth.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *out) {
    fprintf(out, "usage: alldav-admin --store-dir DIR <command> ...\n"
                 "  app-password add <user> <label>\n"
                 "  app-password revoke <user> <id>\n"
                 "  app-password list <user>\n");
}

int main(int argc, char **argv) {
    const char *store_dir = NULL;
    int i = 1;
    while (i < argc && strncmp(argv[i], "--", 2) == 0) {
        if (strcmp(argv[i], "--store-dir") == 0 && i + 1 < argc) {
            store_dir = argv[i + 1];
            i += 2;
        } else {
            usage(stderr);
            return 2;
        }
    }
    if (!store_dir || i >= argc || strcmp(argv[i], "app-password") != 0) {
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
        ad_auth_err_t e = ad_apppw_add(store_dir, user, label, password, &id);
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
        ad_auth_err_t e = ad_apppw_revoke(store_dir, argv[i], argv[i + 1]);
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
        ad_apppw_entry_t *entries = NULL;
        size_t n = 0;
        ad_auth_err_t e = ad_apppw_list(store_dir, argv[i], &entries, &n);
        if (e != AD_AUTH_OK) {
            fprintf(stderr, "alldav-admin: list failed (err %d)\n", (int)e);
            return 1;
        }
        for (size_t k = 0; k < n; k++) {
            printf("%s\t%s\tcreated=%ld\tlast_used=%ld\n", entries[k].id, entries[k].label,
                   entries[k].created, entries[k].last_used);
        }
        ad_apppw_entries_free(entries, n);
        return 0;
    }
    usage(stderr);
    return 2;
}
