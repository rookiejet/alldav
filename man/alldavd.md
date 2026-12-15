% ALLDAVD(1) alldav | User Commands

# NAME

alldavd - alldav DAV server daemon (CalDAV, CardDAV, WebDAV)

# SYNOPSIS

**alldavd** [*config-file*]

**alldavd** **-t** *config-file*

# DESCRIPTION

**alldavd** is the production entry point for the alldav DAV
server. It serves WebDAV, CalDAV, and CardDAV from a filesystem
store (plain files) or a Radicale-compatible vdir store, through
the libh2o adapter (libdavh2o).

Behaviour is controlled entirely by an INI configuration file
(see `docs/configuration.md` in the source tree); a worked example
is installed as `examples/alldavd.ini`. Validation is strict:
unknown sections or keys are fatal, because a typo must never
silently weaken security. Run with **-t** to validate a config
file and print a summary without serving.

Current slice status: serving is plain HTTP on a loopback bind
only. TLS listeners, worker pools, privilege drop after bind,
LDAP authentication, app passwords, and SIGHUP reload are later
phases (DESIGN Sec. 11-12). The daemon refuses to start if the
config enables TLS or a non-loopback host, rather than serving
plaintext - so a config that passes `-t` today is also the config
shape later phases will accept.

# OPTIONS

**-t**
: Config-test mode: load and validate *config-file*, print a
  summary of the effective settings, and exit without serving or
  touching the storage tree.

# CONFIGURATION

Sections: `[server]`, `[tls]`, `[auth_ldap]`,
`[auth_app_password]`, `[rights]`, `[storage]`, `[dav]`,
`[nextcloud]`, `[limits]`, `[log]`. Key points:

- `[storage] root` is required. Setting `[storage] uid` selects
  the vdir store for that principal instead of the plain fs tree.
- Secrets use `*_file` keys only (`private_key_file`,
  `bind_password_file`, ...). The file must be a regular file
  with mode 0600 or 0400; contents are read at startup and never
  logged.
- `[rights] type` is one of `owner_only` (default),
  `owner_write`, `authenticated`, or `file`.
- `[nextcloud] enabled = yes` turns on the `/remote.php/dav`
  Tier-1 mount (files + chunking v2); `user` optionally restricts
  the user segment.

# ENVIRONMENT

ALLDAV_BASIC_USER, ALLDAV_BASIC_PASS
: Test-only Basic-auth stub inherited from the adapters. When
  the user variable is set, requests must present matching
  credentials. Real authentication (LDAP, app passwords) is a
  later phase; do not expose this stub beyond loopback testing.

# EXIT STATUS

0
: Config test passed, or clean shutdown.

1
: Config invalid, store could not be opened, unsupported
  setting for this phase (TLS enabled, non-loopback host), or
  listener failure.

2
: Usage error.

# FILES

`/etc/alldav/alldavd.ini`
: Conventional config path used by the example systemd unit.

# SEE ALSO

**alldavd-h2o**(1), **alldavd-standalone**(1),
`docs/configuration.md`, DESIGN.md Sec. 11-12 (authentication
and configuration) in the alldav source tree.
