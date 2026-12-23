# Nitro experiment

## Git hooks

```bash
bash scripts/install-git-hooks.sh
```

Pre-commit runs `pnpm types`, `pnpm format`, and `pnpm test` in each `*-service`, then `npx cspell`.

## Shared TypeScript

The repo is a pnpm workspace: run `pnpm install` once at the root (one `pnpm-lock.yaml`).
Code used by more than one service lives in [`packages/tee-common`](packages/tee-common) and is
imported as `@idos/tee-common/<file>.ts`. It is plain `.ts` with no build step, so an edit is
picked up by every service immediately. Docker images are built with the repo root as context.

## Enclave EIF from GitHub Actions

`.github/workflows/<service>-eif-<env>.yml` builds the EIF of `enclave-service`,
`entropy-service` or `proxy-service` with the custom kernel from `aws-nitro-kernel/blobs`:
the `staging` workflows on every push to `deploy_to_staging`, the `production` ones on every
push to `master` (or manually via *Run workflow*). `facesign-service` has no workflow and is
built on the host. They use
[idos-network/nitro-enclaves-eif-build-action](https://github.com/idos-network/nitro-enclaves-eif-build-action).

Each run uploads `idos-<service>.eif` + `idos-<service>-info.json` as the artifact
`idos-<service>-eif-<commit sha>` and prints the EIF sha256 and PCR0-2 in the job summary.
The PCRs belong to that exact file, so deploy the file, don't rebuild on the host.

### Download to the EC2 host

One-time: install `gh` and log in with a fine-grained PAT scoped to this repo with
*Actions: Read*.

```bash
sudo dnf config-manager --add-repo https://cli.github.com/packages/rpm/gh-cli.repo && sudo dnf install -y gh
gh auth login --with-token   # paste the token
```

Then, on the host (the `sync_*.sh` scripts copy it to `~/`):

```bash
./update-from-github.sh enclave                       # latest successful staging run
./update-from-github.sh enclave production            # latest successful production run
./update-from-github.sh enclave staging 123456789     # a specific run id from the run URL
```

The first argument is `enclave`, `entropy` or `proxy`, the second `staging` (default)
or `production`; together they pick the workflow `.github/workflows/<service>-eif-<env>.yml`
and the EIF name the service's `enclave-run.ash` expects. The script downloads the artifact, checks that `describe-eif`
of the downloaded file gives the same PCRs as the info JSON from GHA, installs both into
`$NITRO_CLI_ARTIFACTS`, prints the sha256 + PCRs to compare with the job summary,
terminates any running enclave and starts the new one via the service's
`scripts/enclave-run.ash` (console attached, like the manual flow).
`enclave-build.ash` is not needed on the host.

## Proxy service

`proxy-service` keeps vendor API credentials inside the TEE so the main app only holds what it
is allowed to call. `POST /arm` (one of the `ARM_TOKENS` from `config.env` as bearer) stores a host
Ed25519 public key, the vendor (`api: "iron" | "persona" | "sumsub" | "kalshi"`, where `iron` is MoonPay Enterprise) with its credentials (`auth`), the
vendor `environment` (`production` | `sandbox`, mapped to a vendor origin baked into the image) and an
allowlist of `{ method, path }` (Express route syntax) as one encrypted blob, and returns
an `id`; `DELETE /arm/{id}` disarms. The host then calls `ANY /proxy/{id}/<vendor path>` with
`Authorization: Bearer <EdDSA JWS>` over `{ method, path, bodySha256, iat, exp }`; the enclave
checks the allowlist, builds the vendor authorization (`proxy-service/providers/vendors/`) and
passes the vendor response through. Call examples: [`proxy-service/README.md`](proxy-service/README.md).

## KMS decrypt with Nitro attestation (enclave-service, proxy-service, facesign-service)

The enclave has no AWS identity of its own: it borrows the host's instance role over the
IMDS vsock proxy. A plain `kms:Decrypt` with those credentials works from the host just as
well, so whoever controls the host could decrypt the LUKS password and the FLE keys. To stop
that, these services decrypt with an attestation document, and the KMS key policy
(infra, for enclave-service `lib/enclave-tee/kms.tf`, `enclave_measurements`) can require the
PCRs of our EIF.

### How the enclave gets and uses its attestation

- `@idos/nitro-nsm` (`packages/nitro-nsm`) asks the Nitro Secure Module (`/dev/nsm`, from
  the `nsm.ko` our kernel blobs load) for an attestation document. Node has no ioctl, so that
  one call is a Rust addon (`src/lib.rs`, a napi wrapper around AWS's
  [aws-nitro-enclaves-nsm-api](https://github.com/aws/aws-nitro-enclaves-nsm-api) crate,
  trimmed from [aws-nitro-enclaves-nsm-node](https://github.com/PrivadoID/aws-nitro-enclaves-nsm-node)).
  The `nsm` stage of each service's Dockerfile builds it with `cargo build --locked` (on Alpine,
  for facesign-service on Debian, to match the libc of its image);
  `Cargo.lock` pins every crate with its checksum. The hypervisor signs the document, and it
  contains PCR0-2 of the running EIF plus a fresh RSA public key generated inside the enclave.
- That document goes into `kms:Decrypt` as `Recipient`. KMS checks the signature, evaluates
  `kms:RecipientAttestation:PCR0/1/2` from the key policy and returns no plaintext, only
  `CiphertextForRecipient` (a CMS envelope) encrypted to that RSA key, which
  `packages/nitro-nsm/kms-decrypt.ts` opens inside the enclave with `openssl cms`.
- The host credentials still authenticate the call (the AWS SDK's default provider chain).
  Once the policy requires PCRs, they're useless without an attestation from our EIF.
- The call takes the same route as every other AWS call from the enclave: the in-enclave
  socat to the host's vsock proxy. The host side only forwards TCP; TLS to
  `kms.<region>.amazonaws.com` terminates inside the enclave.
- An enclave in **debug mode** (`nitro-cli run-enclave --debug-mode`, which
  `--attach-console` implies) gets attestations with all-zero PCRs. A PCR-restricted key
  therefore only decrypts for a non-debug enclave, see the rollout below.

What decrypts this way (`kms_decrypt` in `shared/aws.ash`, which runs `packages/nitro-nsm/aws.ts`):

- LUKS password, `enclave/luks_entropy_password.enc` (`shared/nbd.ash`). The key file gets the
  same bytes as before, so existing volumes keep opening. Like the generate-once secrets it
  is uploaded with `If-None-Match: *`, so a failed download can't replace the password of an
  existing disk and the bucket policy can require the header on every `PutObject`.
- FLE master key, `enclave/fle_master_key.enc` (`enclave-service/scripts/run.ash`). libmongocrypt's
  `aws` provider can't send a Recipient, so session fields are encrypted in-process with
  AES-256-GCM (`packages/tee-common/aes-gcm.ts`, key HKDF-derived from this master key, AAD
  the field plus the record's plaintext `sessionId`, public keys and `createdAt`). The 96-byte
  master key is generated once, KMS-encrypted with the FLE key
  (`AWS_KMS_FLE_ARN`), stored in S3 with `If-None-Match: *` (a failed download never
  overwrites it), decrypted at boot into `/run/secrets` (enclave RAM, not the NBD disk), and
  passed only to the express service as `FLE_MASTER_KEY`.
- Session-signing key, `enclave/signing_key.enc` (`providers/signing.ts`). KMS `Sign` can't
  carry a Recipient, so with a KMS signing key the host role could mint session JWS chains.
  Instead an Ed25519 key (PKCS#8 PEM) is generated once the same way as the FLE master key,
  but KMS-encrypted with its own symmetric key (`AWS_KMS_SIGNING_WRAP_ARN` in `config.env`),
  decrypted at boot into `/run/secrets/signing_key` and passed to express as `SIGNING_KEY`.
  A separate key keeps the two secrets under separate policies.
  Signing happens in-process; `AWS_KMS_SIGNING_KEY_ARN`, the asymmetric KMS signing key, is
  no longer read. The JWKS `kid` is
  the key's RFC 7638 thumbprint, so it changes with the key; verifiers resolve keys through
  `jku`, and jose fetches the JWKS again on an unknown `kid`. There is no rotation: one key,
  kept for as long as `signing_key.enc` exists.
- proxy-service does the same for its LUKS password (`proxy/luks_entropy_password.enc`). It has
  no master key and no signing key: every armed record gets its own AES-256 data key from
  `kms:GenerateDataKey` on `AWS_KMS_ARMED_ARN` (`proxy/config.env`), with the attestation as
  Recipient and the `armedId` as encryption context. Only the KMS-wrapped data key is stored
  next to the record; reading it is an attested `kms:Decrypt` (`packages/nitro-nsm/kms-decrypt.ts`),
  cached in memory per `armedId` for 10 minutes and evicted on disarm
  (`proxy-service/providers/db.ts`). The unwrap pins `KeyId`, so a wrapped key from any other KMS
  key the role can decrypt with is refused. A leaked data key opens one record, and every unwrap
  is in CloudTrail with its `armedId`. A key policy change stops new unwraps once KMS has
  propagated it (eventually consistent); keys unwrapped before that stay usable for up to 10
  more minutes.
- facesign-service does the same for its LUKS password (`facesign/luks_entropy_password.enc`), the
  FaceTec private key (`facesign/facetec_private_key.pem.enc`) and the JWT signing key
  (`jwt_token_private.pem.enc`, in the bucket root). The two private keys are generated once
  (`facesign-service/scripts/run.ash`) and their public halves are stored next to them,
  unencrypted. AWS CLI stays in the image for S3 and `kms encrypt`. The keys live in
  `lib/facesign-tee` and aren't PCR-restricted yet, see "Rollout of facesign-service".
- FaceSign's image master key, `facesign/fle_master_key.enc`: 96 random bytes, generated once and
  KMS-encrypted with facesign's FLE key (`AWS_KMS_FLE_ARN`). It's decrypted at boot into
  `/run/secrets` and passed only to the FaceTec server and the express service as
  `FLE_MASTER_KEY`. Both use it as the `local` provider of Mongo FLE, so neither calls KMS for
  images. It wraps the data key `fle-images-encryption-v2` in
  `facetec-server-encryption.__keyVault`. The FaceTec server creates that data key when it's
  missing and encrypts an empty value at every start, so with a wrong master key it exits instead
  of failing at the first stored image. Node (`facesign-service/providers/db.ts`) only decrypts and
  never creates the key.
- entropy-service has no NSM addon, so its `kms_decrypt` through `aws.ts` fails until it is
  reworked. Its keys live in `lib/entropy-tee` and aren't PCR-restricted.

Losing `enclave/fle_master_key.enc` (or the enclave's FLE KMS key) makes all stored sessions
unreadable; losing the proxy's `AWS_KMS_ARMED_ARN` key makes all armed records unreadable.
Losing `facesign/fle_master_key.enc` (or facesign's FLE KMS key) makes all stored images unreadable.
If the file was deleted, the next boot generates another master key and the FaceTec server refuses
to start with it: restore the file's earlier version (the bucket is versioned) and restart. If there
is none, the images are lost. Stop the enclave, run step 5 of "Rollout of the FaceSign image key"
with `name = "fle-images-encryption-v2"` until "to remove" is 0, delete the data key with
`vault.deleteOne({ keyAltNames: "fle-images-encryption-v2" })` and start again.

Sessions (enclave-service) and armed records (proxy-service) live in DynamoDB tables named by
`DYNAMODB_SESSIONS_TABLE` / `DYNAMODB_ARMED_TABLE` in each `config.env`; neither service uses
Mongo any more. Both need a `dynamodb.<region>.amazonaws.com` entry in their `vsock.json`.
The old `enclave.idOSEnclave`, `enclaveEncryption` and `proxy.idOSProxyArmed` Mongo data can
be dropped, and `MONGO_URI` / `MONGO_HOST` removed from `enclave/config.env` and `proxy/config.env`.

### Attestation endpoint

`GET /attestation?nonce=<base64url, up to 64 bytes>` returns `{ "attestation": <base64> }`,
the COSE_Sign1 document from `/dev/nsm` (`getAttestationDocument` of `@idos/nitro-nsm`). It carries the EIF's `pcrs`, the caller's `nonce`
and, as `public_key`, the signing key from `/.well-known/jwks.json` (SubjectPublicKeyInfo
DER). A verifier checks the certificate chain up to the AWS Nitro root, the PCRs against the
GHA job summary, the nonce, and that `public_key` matches the JWK it verifies `jwtChain`
with. Attestation requires the NSM: outside an enclave the endpoint answers 500. The route is
rate limited to 100 requests per client address in 15 minutes (429 beyond that), the same
window the other services use.

proxy-service serves the same route without `public_key` (it has no key of its own): the
document proves that an enclave running the measured EIF produced it for this nonce, nothing
more. Nothing from the TLS session goes into it, so it doesn't bind the enclave to the TLS peer.

### Trust assumption: who writes the generate-once secrets

Attestation gates only the decrypt. The encrypted files in S3 are not authenticated: whoever can
call `kms:Encrypt` on the key and write `enclave/*.enc` chooses the secret the enclave boots
with. Today that is the instance role, which the host holds too. A host operator can delete
`signing_key.enc` or `fle_master_key.enc`, upload the ciphertext of a key they know, and the
next boot decrypts it under a valid attestation. With the signing key they can then forge
session `jwtChain`s that verify against the JWKS key the attestation binds to the PCRs.
`If-None-Match: *` only protects an object that still exists.

So until infra closes this, the PCR condition keeps the secrets confidential from the host
but doesn't prove where they came from. To close it (`lib/enclave-tee`):

- Deny the instance role `s3:DeleteObject` on `enclave/*.enc` and every `s3:PutObject` that
  isn't a conditional create, and turn on bucket versioning or Object Lock, so an existing
  ciphertext can't be replaced.
- Drop `kms:Encrypt` from the instance role once the secrets exist, and grant it again only
  for a planned regeneration.
- The first write stays trust on first use: nothing distinguishes the enclave's first boot
  from the host writing the object before it.

### Rollout

0. Infra: create the KMS key that wraps the signing key, put its ARN into `config.env` as
   `AWS_KMS_SIGNING_WRAP_ARN`, let the instance role read and write
   `enclave/fle_master_key.enc` and `enclave/signing_key.enc` (below) and apply. Without
   this the new EIF fails at boot.
1. Deploy the new EIF with `enclave_measurements` still empty (no PCR condition). The boot
   log should show `fle_master_key` and `signing_key` fetched or generated. Check that new
   sessions round-trip, that `/.well-known/jwks.json` serves the new `kid` and that
   `/attestation` returns a document whose `public_key` matches it. Sessions created before
   the deploy are dropped, so clients have to create a new session.
2. Switch `enclave-service/scripts/enclave-run.ash` to a non-debug run (drop
   `--attach-console`, read logs through Loki/vector), redeploy, and check that boot still
   works. Then add that EIF's PCR0/1/2 from the GHA job summary to `enclave_measurements` in
   `aws-staging-tee` / `aws-production-tee`.
3. `terraform plan` + apply. From now on, add each new EIF's PCRs to `enclave_measurements`
   before deploying it, and drop the old ones afterwards.

### Rollout of facesign-service

The image goes first, the key policy second. The other way round, the running image could no
longer decrypt its secrets at the next start. Staging first, then production.

1. Before building, check that the secrets bucket holds `facesign/luks_entropy_password.enc`,
   `facesign/facetec_private_key.pem.enc`, `facesign/facetec_public_key.pem`,
   `jwt_token_private.pem.enc` and `jwt_token_public.pem`. If one is missing, stop and find out
   why. Copy the current `idos-facetec.eif` aside, because `enclave-build.ash` deletes it.
2. Build and start with `facesign-service/scripts/enclave-build.ash` and `enclave-run.ash`. The
   enclave runs outside debug mode, so output before s6 starts isn't visible anywhere: a failed
   boot shows as an enclave missing from `nitro-cli describe-enclaves` and a failing health
   check. To see the output, start the same file once by hand with `--attach-console`. That works
   only until the key policy requires PCRs.
3. Check that:
   - `nitro-cli describe-enclaves` shows `Flags: NONE`
   - `/health` answers and logs arrive in Loki
   - a liveness call works
   - a FaceSign token still verifies in entropy-service
   - none of the five objects has a new version
   - CloudTrail shows the `Decrypt` calls on the LUKS, FaceTec and JWT keys with recipient
     attestation data
4. Only then change infra: require PCR0-2 for `kms:Decrypt` on those three keys, the way
   `lib/enclave-tee/kms.tf` does. The FLE key shares their policy document (`facesign_enclave`),
   so all four change together, in step 7 of "Rollout of the FaceSign image key". Take the PCRs
   from the host's build of the deployed file; a rebuild gives different ones.
5. Way back: before step 4, start the saved `.eif`. After step 4, revert the key policy first,
   then start the old file.

A boot never replaces a stored key: if the download fails, the upload of the new key is refused
and the boot stops. Start it again. The public half is uploaded before the private one, so when a
first boot fails between the two uploads, every later boot stops at the refused public upload.
Confirm that the private key's `.enc` really doesn't exist, delete the orphaned public file
(`facesign/facetec_public_key.pem` or `jwt_token_public.pem`; it protects nothing yet) and start
again. If the `.enc` does exist, don't delete anything: the download is what fails.

### Rollout of the FaceSign image key

Images stored before this deploy are given up: they are removed, not re-encrypted. Enrollments,
matching and login keep working without them. Relay doesn't: a session whose selfie is gone and that
has no idOS credential yet can't be finished, and its client APIs that return a selfie or KYC data
fail for sessions of the last 14 days. Staging first, then production.

1. "Rollout of facesign-service" is done up to its step 3. Copy the running `idos-facetec.eif`
   aside, because `enclave-build.ash` deletes it.
2. Infra: let the instance role read and write `facesign/fle_master_key.enc` (see "Infra changes
   this needs"). `config.env` stays as it is.
3. Relay: count the sessions with a selfie id from the last 14 days and no idOS credential yet, and
   tell whoever runs relay. Go on only if losing them is acceptable.
4. Build with `facesign-service/scripts/enclave-build.ash`. It stops the running enclave, which has
   to stay stopped until step 6: the previous image would keep storing images under the old key.
5. Remove the old images. Connect with `mongosh` as in infra's `docs/documentdb-iam-auth.md`. This
   part only counts, so it can also be run earlier:

   ```javascript
   use facetec-sdk-data
   const name = "fle-images-encryption"
   const vault = db.getSiblingDB("facetec-server-encryption").getCollection("__keyVault")
   const id = [...vault.findOne({ keyAltNames: name })._id.buffer]
   const fields = ["data.auditTrailImage", "data.officialIDPhotoImage", "data.auditTrailImageSequence"]
   // Bytes 1 to 16 of an encrypted value are its data key's id; Java stores bytes as signed numbers
   const underKey = f => Object.fromEntries(id.map((b, i) => [`${f}.data.${i + 1}`, b > 127 ? b - 256 : b]))
   const count = () => fields.forEach(f => print(f, "to remove:", db.Session.countDocuments(underKey(f)), "all encrypted:", db.Session.countDocuments({ [f + ".type"]: 6 }), "other form:", db.Session.countDocuments({ [f]: { $type: "binData" } })))
   count()
   ```

   On the first deploy "to remove" must equal "all encrypted" and "other form" must be 0. Otherwise
   stop and find out why. Then:

   ```javascript
   fields.forEach(f => printjson(db.Session.updateMany(underKey(f), { $unset: { [f]: "" } })))
   count()
   ```

   Every number must now be 0. The command removes only these three fields, only where they are
   encrypted under the named key, and can be run again.
6. Start with `enclave-run.ash` and check that:
   - `/health` answers
   - `__keyVault` has `fle-images-encryption-v2` with `masterKey.provider: "local"`
   - a user enrolled before the deploy can still log in and be matched
   - a selfie stored now comes back, and the count of step 5, in a new `mongosh` session with `name`
     set to `fle-images-encryption-v2`, finds it
   - after a restart both still work
7. Infra: require PCR0-2 for `kms:Decrypt` on the FLE key together with the other three facesign
   keys (step 4 of "Rollout of facesign-service"). In production do it between steps 4 and 6, with
   the new build's PCRs, so the host can never open the master key. On staging do it after step 6,
   because a failed boot can't be debugged with `--attach-console` once it applies.

If the order goes wrong:

- The new image started before step 5: matching and duplicate search fail for users enrolled with a
  selfie in the last 14 days, and old selfies answer 500. Run step 5; nothing else is damaged.
- Step 5 ran while the previous image still worked: it stores more images under the old key. Stop it
  and run step 5 again.

Way back:

1. If the policy of the facesign keys already requires PCRs, revert that first.
2. Stop the enclave and run step 5 with `name = "fle-images-encryption-v2"`: the previous image can't
   read images stored since the deploy, and enrollments that carry one would fail. In this direction
   only "to remove" has to reach 0.
3. Start the saved `.eif`. It uses the old data key, or creates one if that is gone.

Images removed in step 5 don't come back. To deploy again, repeat from step 4.

What can be deleted, and when:

- The old data key, once step 6 is confirmed and "to remove" is 0 for it:
  `vault.deleteOne({ keyAltNames: "fle-images-encryption" })`. The way back works without it.
- facesign's FLE KMS key: never. It protects the master key.
- DocumentDB snapshots from before the deploy hold old images for up to 30 days. After restoring
  one, run step 5 before starting the new image.

The host can still write to the database, so it could give the new name to a data key it knows. That
is the same kind of limit as the one for the secrets in S3 above.

### Infra changes this needs

`lib/facesign-tee/iam.tf`, `aws_iam_role_policy.facesign_s3_access`: add
`"${aws_s3_bucket.secrets.arn}/facesign/fle_master_key.enc"` to `ReadConfigAndSecrets` and
`WriteGenerateOnceSecrets`, before the image key's deploy. The PCR condition in
`lib/facesign-tee/kms.tf` comes with step 7 of that rollout.

`lib/enclave-tee/iam.tf`, `aws_iam_role_policy.enclave_s3_access`: add
`"${var.secrets_bucket_arn}/enclave/fle_master_key.enc"` and
`"${var.secrets_bucket_arn}/enclave/signing_key.enc"` to `ReadConfigAndSecrets`
(`s3:GetObject`) and `WriteGenerateOnceSecrets` (`s3:PutObject`). The FLE key policy needs
nothing new: `kms:Encrypt` (generate-once) and `kms:Decrypt` (attested) are already granted to the instance role.

`lib/enclave-tee/kms.tf`: a new symmetric key (`ENCRYPT_DECRYPT`) for the signing key, with
`kms:Encrypt` and `kms:Decrypt` for the instance role and the same `enclave_measurements`
PCR condition on `kms:Decrypt`. Its ARN goes into `enclave/config.env` as
`AWS_KMS_SIGNING_WRAP_ARN`. The KMS Ed25519 signing key (`AWS_KMS_SIGNING_KEY_ARN`) and its
`kms:Sign`/`kms:GetPublicKey` grant can go once no verifier still trusts the old `kid`.

### Infra for proxy-service (`lib/proxy-tee` or wherever its keys live)

The instance role needs `kms:GenerateDataKey` + `kms:Decrypt` on `AWS_KMS_ARMED_ARN` (no
`kms:Encrypt`; the proxy no longer reads `proxy/fle_master_key.enc`), plus `kms:Encrypt` +
`kms:Decrypt` on `AWS_KMS_LUKS_ARN`. Every armed-key call carries an attestation, so the key policy
can require `kms:RecipientAttestation:PCR0-2` on both `kms:GenerateDataKey` and `kms:Decrypt` as
soon as there is a non-debug EIF to measure (`proxy-service/scripts/enclave-run.ash` still runs
with `--attach-console`, i.e. debug mode with all-zero PCRs). Until then the host role can unwrap
data keys itself. Worth adding: a CloudTrail alert on armed-key `Decrypt` without a recipient. The
trust assumption above applies to `proxy/luks_entropy_password.enc` the same way.

In `proxy/config.env`, rename `AWS_KMS_FLE_ARN` to `AWS_KMS_ARMED_ARN` (the same key ARN works);
without it the proxy refuses to boot. The proxy never ran with the master key, so there are no
records to migrate: delete `proxy/fle_master_key.enc` if it exists.

### Open decisions

- **entropy-service** has the same `aws` FLE provider and host-callable keys
  (`lib/entropy-tee`). It's untouched here. Hardening it means the same three steps: the `nsm`
  stage and `@idos/nitro-nsm` in its image, AES-GCM from `packages/tee-common/aes-gcm.ts` instead of FLE, and PCR conditions in its key policy.

## Setting up facesign service

1. Follow up [FaceTec SDK](./facetec-sdk/README.md)
3. Run `bash sync_instance.sh EC2_IP_ADDR` from root dir.
4. `ssh ec2-user@"$(cd terraform; terraform output -raw ec2_public_ip)" bash server/facesign-service/scripts/enclave-build.ash`
5. `ssh ec2-user@"$(cd terraform; terraform output -raw ec2_public_ip)" sudo reboot`
6. `ssh ec2-user@"$(cd terraform; terraform output -raw ec2_public_ip)" bash server/facesign-service/scripts/enclave-run.ash`

This boots the enclave outside debug mode, so there is no console to read. The logs go to Loki
through vector, see "Rollout of facesign-service" for the checks and for debugging a failed boot.

> ⚠️💸 Warning 💸⚠️
>
> The needed instance type to get this running is pretty expensive (because we need a lot of memory to build and run the EIF). Don't let it idle mindlessly.

## Remaining TODOs

### Didn't even think about it yet
- Revisit the code changes we did in prior years to make Popeye work, and see if we want/need to forklift something into here.

### Annoyances
- There's a couple of places with `#SSH#` that were left in this repo just in case we need to debug stuff inside the enclave. This is not meant to be shipped.
- The current setup doesn't include the frontend. That's ok for the target end result, but it makes it clunky to test end-to-end.
- The image building process is very close to FaceTec's original, which has a lot of room for improvement.

### Known security concerns
- Encrypt the stuff we put on mongo with a KMS key. Use FLE: https://docs.aws.amazon.com/documentdb/latest/developerguide/field-level-encryption.html
  - There are only three biometric fields: faceScan, auditTrailImage, lowQualityAuditTrailImage. We don't store the audit images, and FaceTec has its own encryption for the faceScan (which is actually a faceVector).
  - Checked with FaceTec, and their security audit didn't flag this as a concern.
  - It would be great to encrypt everything in mongo nonetheless, but only out of a generic fear that a future update might introduce storage of new sensitive data.
- We're using hard-coded credentials for docdb. These should be gotten from Secrets Manager.
  - We tried using Secrets Manager, but we couldn't find a way to get terraform to behave on time.
  - Since we can't use SM, the operator needs access to the secret to create the docdb instance.
  - We don't think this is dangerous since it only allows an operator to get access to mongo-store data, which we know is already unusable enough.
