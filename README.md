# gray-latchkey

Inject stored credentials into `curl` commands that target configured
hosts. Port of pi's `latchkey` extension.

`tool/before` on `bash` finds every `curl` invocation in the command; when
every address in it is a configured host and it doesn't already carry that
header, the call is rewritten to
`curl -H '<Header>: <prefix><key>' …` via `decision:"modify"`. `tool/after`
scrubs every known secret value out of the tool result, so the echoed
command and curl's own output show `Bearer [redacted-by-latchkey]` instead
of the key.

## Config

`~/.gray/latchkey/config.json`:

```json
{"hosts": {
  "api.example.com": {"header": "Authorization", "prefix": "Bearer ",
                       "key_env": "EXAMPLE_TOKEN"},
  "internal.lan":    {"header": "X-Api-Key", "key": "literal-not-advised"}
}}
```

- `key_env` — read the secret from this env var at call time (**preferred**)
- `key` — literal secret in the config file (supported, discouraged)
- `header` (default `Authorization`), `prefix` (default `""`)

Write each host as a bare name or address, with a port if only that port
should match: `api.example.com`, `localhost:8080`. The match is exact, so
`example.com` does not cover `api.example.com`; list each one. Secrets are
never logged or shown — `/latchkey` lists host, header, key source, and
`set`/`MISSING`, and flags a host that can never match.

## When a call gets no key

The call then runs as you wrote it, without the header. That happens when:

- any address in the call is another host, or has a login in it
  (`user@host`)
- an unquoted variable or wildcard could add an address. Quote it:
  `curl "https://api.example.com/users/$ID"`
- an option can send the request elsewhere (`--proxy`, `--connect-to`,
  `--resolve`, `--config`, `--next`, a `Host:` header …) or isn't one this
  plugin knows
- it follows redirects (`-L`) and the header isn't `Authorization` or
  `Cookie`. curl drops those two when a redirect changes host and passes
  every other header on
- the command sets a proxy variable or touches `.curlrc`
- the shell wouldn't run it: a heredoc body, a comment, or quoted text

## Commands

- `/latchkey` — configured hosts and whether each key resolves

## Wire

`plugin/manifest`, `tool/before`, `tool/after`, `command/run`,
`plugin/shutdown`. Protocol 2.0. No state, no capabilities.

## Install

```sh
cargo build --release
gray plugin install ./target/release/gray-latchkey
export EXAMPLE_TOKEN=…   # in gray's environment
```

## Limits

Injection only fires on `bash` calls whose text contains a literal `curl`
token in command position (start, `;`, `|`, `&`, `(`, or after
`sudo`/`env`/`VAR=x`-style prefixes) — `echo curl host` won't touch it.
It checks what the command line says, so a proxy already set in your own
environment or `~/.curlrc` still applies, and a command that saves curl's
verbose output to a file saves the key with it.
The secret does pass through the tool args for one hop — redaction in
`tool/after` keeps it out of results, but host-side arg logging is outside
this plugin's reach. Short secrets (< 4 chars) are injected but not
scrubbed.
