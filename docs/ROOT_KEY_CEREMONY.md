# Root key ceremony

The SLH-DSA root is the one key whose compromise PQM cannot recover from: it
decides which signing keys are valid. It is needed only for `init` and
`rotate-key`, so it should live on a machine that never touches a network.
This procedure keeps it there. Every command below was run as written against
pqm 0.3.1.

## Roles and material

- **Offline machine**: air-gapped laptop or live USB, full-disk encryption, no network or Bluetooth.
- **Online machine**: the build or release server that publishes packages.
- **Transfer media**: two write-once or freshly formatted USB drives.
- **Backup media**: two encrypted drives (for example LUKS or VeraCrypt), stored in separate places.
- At least two people: an operator who runs the commands and a witness who reads the
  fingerprint aloud and signs the ceremony log.

## 1. Create the root (offline)

```console
$ pqm init
$ pqm export-trust bundle.pqmtrust      # prints the root fingerprint
```

The witness writes the 64-hex-character root fingerprint on the paper ceremony log.
That fingerprint is what every installer will pin.

Back up `.pqm/keys/root.key` (128 bytes) onto both encrypted backup drives.

## 2. Hand the online machine everything except the root (offline → online)

Copy `.pqm/` to the transfer drive **without** `keys/root.key`:

```console
$ rsync -a --exclude keys/root.key .pqm/ /media/transfer/.pqm/
```

On the online machine, place it in the project and confirm:

```console
$ ls .pqm/keys                 # root.pub  signing-1.key   (no root.key)
$ pqm publish app.tgz          # works
$ pqm export-trust bundle.pqmtrust
$ pqm rotate-key               # fails: "the root key is needed for this operation"
```

## 3. Publish the fingerprint

Publish the root fingerprint through at least two channels you control: for
example the project README and a signed git tag or release notes. Installers
must compare it against the written value, not copy it from the same place
they download the bundle.

## 4. Rotate or revoke a signing key (offline, then sync)

Rotation and revocation are the only routine uses of the root.

1. On the offline machine, run the key event:

   ```console
   $ pqm rotate-key              # adds key N+1, retires key N
   $ pqm rotate-key --revoke 1   # revokes key 1 (signatures by key 1 stop verifying)
   ```

2. Copy back only the new key log and, after a rotation, the new signing key:

   ```console
   $ cp .pqm/keylog /media/transfer/
   $ cp .pqm/keys/signing-2.key /media/transfer/      # rotation only
   ```

3. On the online machine, install them and ship a refreshed bundle:

   ```console
   $ cp /media/transfer/keylog .pqm/keylog
   $ install -m 600 /media/transfer/signing-2.key .pqm/keys/
   $ pqm keys                    # 1 retired, 2 active
   $ pqm export-trust bundle.pqmtrust
   ```

4. Wipe the transfer drive. Delete `signing-*.key` from the offline machine if
   you do not want a second copy there.

The root fingerprint never changes, so installers keep their pin and learn the
rotation or revocation from the new bundle.

## 5. If the online machine is compromised

Treat every signing key it held as stolen. On the offline machine revoke them
all with `pqm rotate-key --revoke <id>`, rotate in a fresh key, and ship the new
bundle. Packages signed by the revoked keys are rejected by every installer that
fetches the new bundle.

An attacker who controls distribution can keep serving the old bundle (a freeze
attack). Installers that require fresh witness cosignatures (`pqm verify --cosigs
… --witness … --max-age …`, see the README) reject it automatically. Without
witnesses, tell installers through a second channel when a revocation happens.

## 6. If the root is lost or compromised

There is no recovery inside PQM: generate a new root, publish the new
fingerprint through every channel, and announce that the old one is retired.
This is why the root stays offline and has two backups.

## Ceremony log template

| Field | Value |
|---|---|
| Date and place | |
| Operator / witness | |
| pqm version (`pqm --version`) | |
| Root fingerprint | |
| Backup drive IDs and locations | |
| Event (init / rotate / revoke ID) | |
| Key-log head after the event (`pqm log`) | |
| Signatures | |
