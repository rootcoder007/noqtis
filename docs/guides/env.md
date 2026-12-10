# Record the machine a capsule was made on

A result can depend on the machine that produced it: the OS release,
the version of a library, a kernel setting. `noqtis seal --env` writes
a snapshot of the machine into the capsule as `noqtis.env.json` before
sealing it, so the seal covers the snapshot with the results. A reader
can see it, and compare it with their own machine.

The snapshot records what the machine said when it was taken. Whoever
seals a capsule can put any snapshot in it, so it describes a machine;
it does not prove one.

## Take a snapshot

```sh
noqtis env                 # print it (one line of canonical JSON)
noqtis env -o env.json     # write it to a file
```

On Linux it holds the host (kernel, release, machine, and the
distribution from `/etc/os-release`), the installed packages (dpkg,
pacman, rpm), the kernel settings under `/proc/sys`, the SHA-256 of
`/etc/os-release`, and the mounts. On Windows it holds the system's
name, version and machine and the installed programs, as Windows lists
them in its registry. On macOS and the BSDs it holds the system's name,
version and machine. Its `notes` say what was not read. The format is
[`noqtis-env-1`](https://noqtis.dev/reference/man/noqtis-env-5/).

Some things stay out unless you ask for them, because a reader of your
results rarely needs them and they can say a lot about a machine:

- the host name (`--with hostname`),
- systemd units (`--with units`),
- sockets waiting for connections (`--with listeners`),
- environment variables, which are recorded only by name in a config.

Files are only hashed. Their contents never go into the snapshot.

## A config

```json
{
  "config_paths": ["/etc/R/Renviron.site", "/etc/hosts"],
  "env_keys": ["LANG", "OMP_NUM_THREADS"],
  "skip": ["mounts"]
}
```

```sh
noqtis env -c env-config.json
```

`config_paths` names files to hash, `env_keys` names variables to
record, and `skip` leaves parts out. A key the format does not know is
a warning. A wrong type, or a path or name given twice, is an error.
noqtis refuses paths that may hold a secret (under `.ssh`, `.gnupg`,
`.aws`, `.kube`, `.docker` and other credential folders, a `private`
folder, files such as `shadow`, `.netrc`, `.pgpass`, `.env`,
`credentials` or `id_*`, in any case and with `\` as `/`) and variable
names with `PASS`, `SECRET`, `TOKEN`, `KEY`, `DSN`, `JWT`,
`DATABASE_URL` or similar words in them, or `PAT`, `PW` or `PIN` as a
word of their own: a SHA-256 of a short secret lets it be guessed.

## Seal it with the results

```sh
noqtis seal -k me.key --env --env-config env-config.json results/
noqtis check -p me.key.pub results/
```

`check` lists `noqtis.env.json` among the files it checked and ends
with a line about the machine:

```
env: Debian GNU/Linux 12 (bookworm), kernel 6.1.0-28-amd64, x86_64 (noqtis.env.json)
```

## Compare with your machine

```sh
noqtis check -p me.key.pub --env-diff results/
```

```
env.diff: this machine against the recorded one
  packages libblas3 amd64 dpkg: 3.11.0-2 -> 3.12.0-3
  sysctls vm.overcommit_memory: 0 -> 1
  env OMP_NUM_THREADS: 8 -> (none)
env.diff: 3 differences
```

The current snapshot is taken the way the recorded one was: the same
parts, files and variables. The differences do not change the exit
status of `check`.

## From the bindings

Each binding takes a snapshot and can add one when it seals:

| Binding | Snapshot | Seal with a snapshot |
|---|---|---|
| R | `nqenvsnap()` | `nqseal(..., env = TRUE)` |
| Python | `noqtis.env.snapshot()` | `noqtis.seal(..., env=True)` |
| Go | `EnvSnapshot` | `SealEnv` |
| Rust | `env::snapshot` | `env::seal` |
| Java | `Env.snapshot` | `Env.seal` |
| JavaScript | `envSnapshot` (`noqtis/node`) | `sealDir(..., { env: true })` |

Each also has `like` and `diff` (R `nqenvlike()` and `nqenvdiff()`, Go
`EnvLike` and `EnvDiff`), as `check --env-diff` uses them. In
JavaScript, WebAssembly reads no file itself: `envSnapshot` of
`noqtis/node` reads them with `node:fs` and hands them over, and on
systems other than Linux it records the host only.

The C functions are `nqdenv`, `nqdenvput`, `nqdenvdiff` and
`nqdenvlike` of the data layer (`nqd.h`).
