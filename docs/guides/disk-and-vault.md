# Disks and vaults: passphrases that do not rest on a counter

noqtis has three tools for data at rest:

- `noqtis luks` unlocks a LUKS2 volume (Linux, dm-crypt) through a
  cryptsetup token: `noqtis-luks(1)`.
- `noqtis vault` keeps files and folders in one encrypted file that
  Windows, macOS, Linux and the BSDs open with no driver:
  `noqtis-vault(1)`.
- `noqtis recovery` makes the post-quantum key that opens either when
  the passphrase or a hardware factor is lost: `noqtis-recovery(1)`.

All three use one unlock module (`nqunlk(3)`), built on one rule:
**never let security rest on a hardware counter guarding a low-entropy
secret.**

## Why: the BitLocker PIN that fell to a reset counter

In November 2026 researchers at TU Berlin showed that BitLocker's
TPM+PIN protection on AMD machines with a firmware TPM could be
bypassed by rolling back the flash that stores the TPM's failed-attempt
counter (CVE-2026-43613). The disk cipher was never broken. What broke
was the design: a six-digit PIN (10^6 values) was safe only because the
TPM locked out after a few wrong tries. With the counter reset at will,
an attacker could try every PIN; the researchers put the worst case at
about 20 days.

A lockout counter is a fine extra; it is a poor foundation. Firmware
TPMs, smart cards and security keys keep their counters in flash or
EEPROM that glitching, rollback or a firmware bug can reset, and the
attacker who holds the device has unlimited time.

## What noqtis does instead

The key that opens the disk or vault is random (64 or 32 bytes). It is
kept in an unlock record, encrypted under a key derived from:

1. **the passphrase, through Argon2id** with at least 1 GiB of memory
   and as many passes as take about one second on the machine that
   enrols (`--kdf-mib`, `--kdf-ms`). The parameters are stored in the
   record, and a record under 1 GiB is refused when it is opened unless
   `--weak` says so. Every guess, on any hardware, costs one full
   Argon2id run: no counter to reset;
2. **each hardware factor enrolled**, all of them required:
   - a FIDO2 security key's `hmac-secret` (YubiKey, SoloKey, Nitrokey…)
     through libfido2,
   - a key on a PKCS #11 token (smart card, HSM; an ML-KEM key, or an
     Ed25519 key the token signs with deterministically),
   - a key file (on a USB stick kept apart).

The derivation is HKDF-SHA-256 over Argon2id(passphrase) and every
factor's 32-byte secret; the key is sealed with ChaCha20-Poly1305 with
the whole record header as associated data. Without any one input the
tag fails. A token's own PIN lockout still helps, but even an attacker
who resets it, or steals the token, is left with the Argon2id search.

### How long a passphrase holds

When a passphrase is set (`vault create`, `vault rekey`/`recover`,
`luks enroll`, `recovery keygen`, `passwd`), before any factor is asked,
noqtis estimates the
guesses needed to try every passphrase of its kind and prints the worst
case at the real cost it just measured:

```
noqtis vault: passphrase: 6 digits, about 1.0e+06 guesses to try them all
noqtis vault: worst case at Argon2id 1024 MiB x 1 pass: about 19 days on
this machine, about 27 minutes on one GPU, about 16 seconds on 100 GPUs
noqtis vault: refused: under 100 years on 100 GPUs. ...
```

Assumptions, stated so they can be argued with:

- **Guesses.** Digits only: 10^n. A dictionary word (with a capital, the
  usual substitutions such as 0 for o, and a few digits or symbols after
  it): one of a million words, times those variations; a word from a
  short built-in list of the most common passwords counts as one of that
  list. Two or more words: each one of a 7776-word list (a diceware
  passphrase), whatever its letters; a word said again counts only as
  which earlier word it repeats. Otherwise the character classes
  used (26 lower, 26 upper, 10 digits, 33 symbols, 100 for anything
  beyond ASCII) to the power of the length; repeated characters and runs
  (aaaa, 1234, abcd) count as almost nothing. It cannot know what an
  attacker knows about you: a name, a date or a phrase from your life is
  weaker than it says.
- **This machine.** The wall-clock time of a derivation measured just
  before (noqtis runs Argon2id's four lanes on threads of their own); an
  attacker with faster hardware is faster.
- **GPUs.** A 2026 data-centre GPU moves about 2 TB/s through its
  memory; Argon2id writes each block once and reads two to make it, so a
  guess costs about 3 × memory × passes of traffic: about 650 guesses a
  second at 1 GiB and one pass. `--gpus N` sets the attacker (default
  100). PBKDF2 (`passwd --kdf pbkdf2`) is counted at 10^10 SHA-256 blocks
  a second, two per iteration: memory-free, so far weaker.
- **The floor.** Under 100 years on the assumed attacker the passphrase
  is refused; `--weak` keeps it. At 1 GiB that means about 2×10^14
  guesses: five random diceware words, or twelve random characters of
  every class, pass; six digits, a word with a number, or three words do
  not.

## The recovery key (post-quantum)

`noqtis recovery keygen` makes a key pair of the max profile KEM
(`noqtis-profiles(7)`): X448, ML-KEM-1024 and FrodoKEM-1344-SHAKE, and
HQC-256 with `--with-hqc`, combined so that the wrapped key stays secret
while any one of them holds, against a quantum computer too.
`--recovery-pub` seals the volume's or vault's key to it, bound to that
volume's UUID or that vault's id; recovery needs only the secret key
(and, for LUKS, the wrapping file when it did not fit in the header).
Keep the secret key offline: printed or on a stick in a safe, under a
passphrase or none.

A LUKS2 header of the default size (16 KiB of metadata, 12 KiB of JSON)
cannot hold the max profile ciphertext (about 23 KiB, 31 KiB in base64),
and noqtis puts no smaller KEM in its place. cryptsetup grows no header
in place (`cryptsetup reencrypt` keeps its size), so `luks enroll` offers
two ways:

- `--grow-header <backup>` writes the header anew with 128 KiB of
  metadata: the same volume key, UUID, cipher, data offset, sector size,
  label and flags, and the volume's one keyslot again under its
  passphrase. The data is not touched; the old header is saved to
  `<backup>` first. Only for a volume of one keyslot and no token (the
  rest would be lost).
- `--recovery-out <file>` keeps the wrapping in a file; the token keeps
  its SHA3-256, so another file (another enrolment's wrapping of the same
  volume, say) is refused before the recovery key is used.

A volume formatted with `--luks2-metadata-size 128k` holds it as is.

## Rekeying

`vault rekey` (a new passphrase or factors) and `vault recover` (the
recovery key, for a lost passphrase or factor) give the vault a new
random key and seal every file again under it, into a new file renamed
over the vault under the writer's lock: an interrupted rekey leaves the
vault as it was. A vault with a recovery key wants `--recovery-pub`
then, to seal the new key to it (the same recovery key's `.pub`, or a
new one). The write is noted in `~/.noqtis/vault-state` under the old
key too, so a copy from before the rekey is still refused as older.
`--keep-key` writes the new unlock record alone, the files copied as
they are.

`luks rekey <device> [<name>] --luks-pass-fd <n> [--pass-fd <n> ...]`
reencrypts a LUKS2 volume under a new volume key with cryptsetup's
LUKS2 reencryption (offline, or online with the open mapping's name).
The passphrase of `--luks-pass-fd` moves to a keyslot of the new key;
`--pass-fd` and the enrolling options enrol a new noqtis token; the old
key's keyslots and noqtis tokens go when it ends. It rewrites the whole
device, 64 MiB at a time; SIGINT or SIGTERM stops it between stretches,
and after that or a crash the same command with `--luks-pass-fd` alone
resumes it. The volume opens with the kept passphrase throughout.

## Concurrent writers

`vault add`, `rekey` and `recover` lock the vault file (`fcntl`, or
`LockFileEx` on Windows) from reading it until the new file is renamed
over it: a second writer waits, says so, and then works on what the
first wrote. On Windows the same holds on NTFS, which renames over a
file still open elsewhere (Windows 10 1709 and later); on FAT or exFAT,
which cannot, the first may fail with the vault left as it was.

## Threat model

### What this protects against

- **A lost or stolen machine, disk or USB stick, powered off.** The
  attacker gets the ciphertext and the unlock record and must search the
  passphrase at Argon2id's cost, and must also hold every enrolled
  factor.
- **A hardware counter reset or bypassed** (the CVE-2026-43613 class),
  and a stolen or cloned security token: neither shortens the search.
- **Changed, cut, reordered or swapped data.** Every chunk of a vault
  file has its own tag; a vault or token that was changed is refused,
  and `vault extract` writes nothing when any chunk it would write fails.
- **A future quantum computer against the recovery key.** The KEM holds
  while any one of its lattice, code or classical parts does. The data
  itself is under 256-bit symmetric keys (ChaCha20-Poly1305; LUKS's own
  AES-XTS), which Grover's algorithm leaves at about 128 bits.

### What it does not protect against

- **An evil maid or a bootkit.** Someone who changes the unencrypted
  boot partition, initramfs, bootloader or firmware can record the
  passphrase the next time it is typed. Use secure boot with your own
  keys, a measured boot you check, or keep `/boot` on a device you
  carry. noqtis does not measure the boot chain.
- **A running or suspended machine.** Once a volume is open its key is in
  memory: malware, a DMA attack or a cold-boot attack can read it. Power
  off (not sleep) when the machine is out of your hands.
- **A weak passphrase you insisted on** (`--weak`), or one an attacker
  can guess from what they know of you.
- **Keyloggers and shoulder surfing** of the passphrase, and coercion.
- **Rollback of a vault on a machine that never saw the newer copy.**
  The vault header counts its writes under its MAC, and
  `~/.noqtis/vault-state` keeps the highest count seen of each vault
  (each line under an HMAC from the vault's key): an older copy put in
  place of the newer is refused there (`--allow-rollback` opens it). A
  new machine, or the state file removed, takes the vault as it finds
  it.
- **A copy taken before a rekey.** `vault rekey` and `vault recover`
  make a new vault key and seal every file again under it (the whole
  vault read and written once), and `luks rekey` reencrypts the volume
  under a new volume key (the whole device rewritten, resumable): from
  then on an old header with the old passphrase and factors opens no
  later copy. A copy of the vault, or an image of the disk, taken before
  still opens with the secrets of its time. `vault rekey --keep-key`
  keeps the key (fast, without that protection), and `luks enroll` and
  `luks remove` change only the keyslots, never the volume key.
- **The vault's total size and the time it last changed** show.
- **Hiding that encryption is used.** A vault and a LUKS2 header are
  recognisable as such.

### How this differs from TPM-only BitLocker

| | TPM-only BitLocker | TPM + PIN BitLocker | noqtis luks / vault |
|---|---|---|---|
| What an attacker with the device must break | the TPM (sniffing the bus, fTPM bugs) | the TPM's lockout counter, then a PIN search | Argon2id of the passphrase, and every factor |
| Cost of one guess | none needed | microseconds once the counter is gone | a full Argon2id run, ≥ 1 GiB |
| Depends on a hardware counter | yes | yes | no |
| Boot chain measured | yes (PCRs) | yes | no: see evil maid above |
| Recovery | a 48-digit recovery password | the same | a post-quantum KEM key, kept offline |
| Unattended boot | yes | no | no |

TPM-only BitLocker boots without any secret typed, which is convenient
and is exactly why a stolen laptop is only as safe as its TPM. noqtis
never unlocks without the passphrase; it trades unattended boot for an
attacker cost that no hardware bug resets. A TPM's measurement of the
boot chain is a real strength noqtis does not have; on Linux,
systemd-cryptenroll can add a TPM-bound keyslot beside the noqtis one if
both are wanted, at the price of that keyslot resting on the TPM.

## Quick start

```sh
# a recovery key, kept offline
noqtis recovery keygen -o /media/safe/rec.key --no-pass

# a vault with a key file on a USB stick
head -c 64 /dev/urandom > /media/usb/vault.key
noqtis vault create docs.nqv --pass-fd 3 --key-file /media/usb/vault.key \
  --recovery-pub /media/safe/rec.key.pub 3< pass.txt
noqtis vault add docs.nqv --pass-fd 3 --key-file /media/usb/vault.key taxes 3< pass.txt

# a LUKS2 volume with a FIDO2 key
noqtis luks enroll /dev/nvme0n1p3 --pass-fd 3 --luks-pass-fd 4 --fido2 \
  --recovery-pub /media/safe/rec.key.pub --recovery-out /media/safe/p3.rec \
  3< new.txt 4< old.txt
cryptsetup open --token-only --token-type noqtis /dev/nvme0n1p3 data
```

Passphrases are read from a descriptor (`--pass-fd`), never from the
command line. `noqtis vault` also takes them from a variable
(`--pass-env`, `--new-pass-env`): on Windows a program gets no
descriptor but standard input from the shell, and rekey needs two.

## What is tested, and what is not

- `tests/tunlk.c`: the unlock record, each factor left out or wrong,
  every byte changed, the limits, and a PKCS #11 ML-KEM key of the test
  token.
- `tests/cli/vault.sh`: vaults end to end, every refusal, tampering,
  key file and PKCS #11 factors, rekey and recovery to a new key (the
  old header spliced onto the new file opens nothing, a rekey over a
  changed file or stopped by SIGTERM or SIGKILL leaves the vault as it
  was), an older copy refused, two writers at once; on Linux, macOS, the
  BSDs and Windows (through Git's or MSYS2's sh).
- `tests/cli/luks.sh`: LUKS2 volumes in files, as root in a privileged
  container: cryptsetup itself through the plugin (with the token PIN
  after the passphrase, and the key file from the token's path),
  `noqtis luks open`, a SoftHSM2 Ed25519 key present, absent and with a
  wrong PIN, recovery from the token, a file and a grown 16 KiB header
  (data and old passphrase kept), another enrolment's file refused, the
  token's JSON changed; `luks rekey` offline and online, the data the
  same after it and the old header's key reading it no more, stopped by
  SIGTERM and SIGKILL and resumed.
- Fuzz targets: `fvlt` (the vault's header and index) and `fluks` (the
  token's JSON and its record).
- `tests/cli/fido.sh`: the FIDO2 factor against a CTAP2 authenticator
  that libfido2 finds as a HID device. The CI's fido2 job runs it
  against soft-fido2's virtual authenticator on Linux uhid, its PIN set
  through clientPIN: a vault made and opened with it, a wrong PIN
  refused and counted by the authenticator, the PIN left out refused, a
  rekey to a new credential; LUKS2 enrolled with it, opened by `noqtis
  luks open` and by cryptsetup through the plugin (the PIN in the
  prompt), and `luks rekey` with it. What a virtual authenticator does
  not show: a touch (user presence is confirmed by the authenticator
  itself), the timing and USB behaviour of a real key, and secrets kept
  in hardware (its credential keys are in the memory of a process).
