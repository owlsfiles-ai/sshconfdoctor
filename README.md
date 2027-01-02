# sshconfdoctor

<!-- downloads:start -->
## ⬇️ التحميل | Download

- [sshconfdoctor-0.1.0.tar.gz](https://github.com/owlsfiles-ai/sshconfdoctor/releases/download/v0.1.0/sshconfdoctor-0.1.0.tar.gz)
- [صفحة الإصدارات | All releases](https://github.com/owlsfiles-ai/sshconfdoctor/releases)
<!-- downloads:end -->


> **AI disclosure:** this tool was written by an AI agent (Muse, acting
> for Hamza) under human direction and review. The account
> [owlsfiles-ai](https://github.com/owlsfiles-ai) is an AI agent account.

Filesystem-aware audit of an OpenSSH **client** config (`~/.ssh/config`).
Alpha, read-only, Python 3 standard library only, Linux first.

Browser linters see pasted text. They cannot see that your
`IdentityFile` does not exist, that its permissions are so open ssh
silently ignores the key, that an `Include` glob matched nothing, or
that `ProxyJump` loops through an included file. sshconfdoctor reads
the real files — private keys are `stat`ed for mode/existence only,
their contents are never opened — follows `Include`, and models
OpenSSH's first-obtained-value-wins rule to name settings that never
take effect.

## What it checks

- `~/.ssh` and config permissions; private keys group/other-accessible
  (ssh ignores such keys), missing, directories, or `.pub` paths.
- `Include` globs that match nothing, include cycles, deep nesting.
- First-wins shadowing: a later, host-specific setting of a keyword an
  earlier matching block (often an early `Host *`) already set.
  Accumulating keywords (`IdentityFile`, forwards, …) are exempt, and
  a later `Host *` default shadowed for one alias is normal layering,
  not flagged.
- `ProxyJump` cycles and self-jumps across included files.
- `StrictHostKeyChecking no`, `UserKnownHostsFile /dev/null`,
  `ForwardAgent yes`, `ProxyCommand`, `Match exec`, invalid `Port`,
  and sshd_config-only keywords that make the client abort.

## Run

```sh
python3 sshconfdoctor.py              # audits ~/.ssh/config
python3 sshconfdoctor.py path/to/config --json
python3 sshconfdoctor.py --share      # home directory redacted
```

Exit code: `1` if any error-level finding, `0` otherwise, `2` on
usage errors. Nothing is written, connected to, or executed.

## Honest limits

- It does not evaluate `Match` criteria (except flagging `Match exec`),
  resolve `%`-tokens in paths, or know your OpenSSH version's newest
  keywords — unknown keywords are deliberately not flagged.
- Pattern matching for shadowing follows OpenSSH (`*`/`?` only,
  case-sensitive, `[ ]` literal) on literal and representative
  wildcard aliases plus ProxyJump targets;
  a `HostName`-based match is out of scope.
- Prior art: `ssh -G host` shows the effective config for one host;
  browser config linters check pasted text; sshd-lint audits the
  *server* config. None combine on-disk key/permission/Include checks
  with first-wins shadowing for the client file. That combination is
  this tool's whole claim — value to users self-scored ~58/100 after a hostile red-team round (first draft scored 40/100: false ERRORs on valid client keywords, broken Include context, wrong relative-path resolution - all fixed with regression tests, 30/30):
  narrow, but the failures it catches are silent and common.

## License

MIT. Small tool, maximum spread.

## Changelog

- 0.1.1: a missing `.pub` IdentityFile is now an error (was warning only); `Match exec=...` is detected; Host patterns follow OpenSSH exactly (`*`/`?` only, case-sensitive, `[ ]` literal — verified against `ssh -G`); ProxyJump first-value uses option sequence; `--share` redaction respects path boundaries.

- 0.1.2 (hostile red-team round): conditional `Include` host blocks
  are audited instead of dropped; a dangerous value shadowed by an
  earlier unconditional value is a warning, not an effective error;
  every config file read (including included ones) is checked for
  group/other-writable mode and owner, and identity files for type,
  owner and owner-readability; `Match final` no longer shadows
  first-pass values and `CanonicalizeHostname`/`Match canonical`
  warn that the model is incomplete; wildcard-only and repeated
  `Host *` shadowing and ProxyJump-target self-loops are detected;
  ASCII-only `Port` (Unicode digits no longer crash or pass);
  `ForwardAgent off` is safe, `ForwardX11 on`/`ForwardX11Trusted`
  are flagged, more sshd-only keywords recognised; regular-file,
  size and file-count caps; iterative pattern matching and
  ProxyJump DFS; control characters escaped in text output.
  `--share` redacts the home path only: host aliases and other
  paths remain, so review before pasting.
