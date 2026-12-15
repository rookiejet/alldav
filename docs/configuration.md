# Configuration

`alldavd` is configured by a strict INI file (DESIGN Sec. 12).
Radicale-style sections; unknown sections or keys are fatal so a
typo cannot silently weaken security. Validate before deploying:

    alldavd -t /etc/alldav/alldavd.ini

A worked example ships in `examples/alldavd.ini`.

## Semantics

- `[storage] root` is required. `[storage] uid` switches from the
  plain filesystem tree to the Radicale-compatible vdir store
  for that principal.
- Booleans are `yes`/`no` (also `true`/`false`, `1`/`0`).
  Integers are range-checked (`[server] port` 1-65535,
  `[limits] max_body_bytes` 1024-1GiB).
- Duplicate keys are fatal. Keys before any section are fatal.
- Inline comments are not supported: `#` inside a value is data.
  Full-line comments start with `#` or `;`.

## Secrets

Password and key material is only ever read from `*_file` keys
(`[tls] private_key_file`, `[auth_ldap] bind_password_file`).
The file must exist, be regular, and have mode 0600 or 0400;
contents are trimmed of trailing newlines, held in memory, and
never logged. There are no inline password keys to typo into
world-readable config files.

## Current-phase refusals (slice 1)

The daemon is mid-build (DESIGN Sec. 11-12 land in stages), so
two settings that parse and validate today are refused at serve
time rather than silently ignored:

- `[tls] enabled = yes` - TLS listeners have not landed; serving
  plaintext instead would be a security downgrade.
- `[server] host` other than loopback - same reason.

`alldavd -t` still accepts both (it reports facts), so configs
can be written ahead; only serve mode refuses. Remove the
refusals as the TLS listener and worker-pool phases land.

## SIGHUP, logging, metrics

Planned per DESIGN Sec. 12 (SIGHUP reloads limits/rights;
structured access log; loopback `/metrics`) but not in slice 1.
`[log] level`/`file` are parsed and currently unused.
