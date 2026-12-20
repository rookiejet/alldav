% ALLDAV-ADMIN(1) alldav | User Commands

# NAME

alldav-admin - alldav administration tool (app passwords, public links)

# SYNOPSIS

**alldav-admin** **--store-dir** *dir* **app-password** **add** *user* *label*

**alldav-admin** **--store-dir** *dir* **app-password** **revoke** *user* *id*

**alldav-admin** **--store-dir** *dir* **app-password** **list** *user*

**alldav-admin** **--store-dir** *dir* **public-link** **add** *user*
*path* [**--rw**] [**--expires** *epoch*] [**--name** *label*]

**alldav-admin** **--store-dir** *dir* **public-link** **revoke** *user* *id*

**alldav-admin** **--store-dir** *dir* **public-link** **list** *user*

# DESCRIPTION

**alldav-admin** manages per-device app passwords for alldav
clients (Nextcloud desktop/Android, DAVx5, and similar) that
authenticate with HTTP Basic. App passwords are separate from
account passwords: each device gets its own credential that an
administrator can revoke without touching the account password.

`add` generates a fresh 43-character password, prints it exactly
once to stdout, and stores only its Argon2id hash. The plaintext
cannot be recovered later; revoke and re-add to rotate. `list`
shows credential ids, labels, creation times, and last-used
times (hashes are never displayed).

# COMMANDS

**app-password add** *user* *label*
: Create a credential for *user* with device *label* (for
  example `nextcloud-desktop` or `android-phone`). Prints the
  credential id and the plaintext password, once.

**app-password revoke** *user* *id*
: Delete the credential with this id. Takes effect immediately:
  the daemon fails closed for that credential from the next
  request.

**app-password list** *user*
: List credentials for *user* (id, label, created, last used).

**public-link add** *user* *path* [**--rw**] [**--expires** *epoch*]
[**--name** *label*] [**--password** *pw*]
: Mint a public-link grant for *user*'s store *path* (read-only
  by default; `--rw` grants read-write). Prints the link id and
  the token-bearing mount URL once. The token is stored in the
  grant file because it is the capability the URL carries, like
  a session cookie value; revoke drops the record. With
  `--password`, the mount additionally requires that password
  (HTTP Basic, user name ignored); only a PBKDF2 hash of it is
  stored.

**public-link revoke** *user* *id*
: Delete the grant with this id. The public mount stops
  resolving the token immediately.

**public-link list** *user*
: List live grants for *user* (id, token, path, permissions,
  created, expiry); expired grants are hidden.

The store directory must match `[auth_app_password] store_dir`
in the daemon config for app passwords, and `[nextcloud]
public_links_dir` for public links. Files are created mode 0600;
the directory is created mode 0700 on first use.

# EXIT STATUS

0
: Success.

1
: Operation failed (credential not found, store error).

2
: Usage error.

# SEE ALSO

**alldavd**(1), DESIGN.md Sec. 11 (authentication) in the alldav
source tree.
