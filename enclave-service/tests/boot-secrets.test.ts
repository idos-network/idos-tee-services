import { spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The boot helpers of shared/aws.ash, sourced in bash with fake `aws` and `node` commands. The
// generate_once calls are taken from the real run.ash files.
const REPO = join(import.meta.dirname, "../..");
const read = (path: string) => readFileSync(join(REPO, path), "utf8");
const secretLines = (path: string) =>
  read(path)
    .split("\n")
    .filter((line) => line.startsWith("generate_once ") || line.includes("/run/secrets/"))
    .filter((line) => !line.startsWith("s6_service"))
    .join("\n");

const FACESIGN = `${secretLines("facesign-service/scripts/run.ash")}
printf %s "$FACETEC_PRIVATE_KEY" > facetec.txt`;
const ENCLAVE = secretLines("enclave-service/scripts/run.ash");

const FACETEC_ENC = "facesign/facetec_private_key.pem.enc";
const FACETEC_PUBLIC = "facesign/facetec_public_key.pem";
const JWT_ENC = "jwt_token_private.pem.enc";
const JWT_PUBLIC = "jwt_token_public.pem";

// S3 is the directory $FAKE/s3, the KMS ciphertext is "wrapped:<base64 plaintext>"
const FAKE_LIB = `
s3_read() {
  [ -z "\${FAIL_GET:-}" ] && cp "$FAKE/s3/$1" "$2"
}
s3_create() {
  if [ "$1" = "\${FAIL_PUT:-}" ] || [ -e "$FAKE/s3/$1" ]; then
    echo "PreconditionFailed" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$FAKE/s3/$1")"
  cp "$2" "$FAKE/s3/$1"
}
`;
const FAKE_AWS = `#!/bin/bash
${FAKE_LIB}
echo "aws $*" >> "$FAKE/calls"
case "$1 $2" in
  "s3 cp") s3_read "\${3#s3://bucket/}" "$4" ;;
  "s3api put-object") s3_create "$6" "$8" > /dev/null ;;
  "kms encrypt") echo "wrapped:$6" ;;
  "kms decrypt") echo "plain-decrypt" ;;
  *) exit 64 ;;
esac
`;
const FAKE_NODE = `#!/bin/bash
${FAKE_LIB}
echo "node $*" >> "$FAKE/calls"
case "$2" in
  s3-get) s3_read "$4" "$5" ;;
  s3-put-new) s3_create "$4" "$5" ;;
  kms-encrypt) echo "wrapped:$4" ;;
  kms-decrypt) [ -z "\${FAIL_DECRYPT:-}" ] && echo "\${3#wrapped:}" ;;
  *) exit 64 ;;
esac
`;

let fake: string;
let secrets: string;

beforeEach(() => {
  fake = mkdtempSync(join(tmpdir(), "boot-"));
  secrets = join(fake, "secrets");
  for (const dir of ["bin", "s3", "cwd"]) {
    mkdirSync(join(fake, dir));
  }
  command("aws", FAKE_AWS);
  command("node", FAKE_NODE);
  writeFileSync(join(fake, "aws.ash"), read("shared/aws.ash").replaceAll("/run/secrets", secrets));
});

afterEach(() => rmSync(fake, { recursive: true }));

function command(name: string, script: string) {
  writeFileSync(join(fake, "bin", name), script);
  chmodSync(join(fake, "bin", name), 0o755);
}

function boot(script: string, env: Record<string, string> = {}) {
  const { status, stdout } = spawnSync(
    "/bin/bash",
    [
      "-c",
      `set -ueo pipefail\nsource "$FAKE/aws.ash"\n${script.replaceAll("/run/secrets", secrets)}`,
    ],
    {
      cwd: join(fake, "cwd"),
      encoding: "utf8",
      env: {
        // Without the directories a real AWS CLI is installed in
        PATH: `${join(fake, "bin")}:/usr/bin:/bin`,
        FAKE: fake,
        HOME_FACESIGN_SERVICE: join(fake, "cwd"),
        S3_SECRETS_BUCKET: "bucket",
        S3_SECRETS_REGION: "eu-west-1",
        AWS_REGION: "eu-central-1",
        AWS_KMS_SECRETS_FACETEC_KEY_ID: "facetec-key",
        AWS_KMS_JWT_KEY_ID: "jwt-key",
        AWS_KMS_FLE_ARN: "fle-key",
        AWS_KMS_SIGNING_WRAP_ARN: "signing-key",
        ...env,
      },
    },
  );
  const calls = existsSync(join(fake, "calls"))
    ? readFileSync(join(fake, "calls"), "utf8").trimEnd().split("\n")
    : [];
  return { status, stdout, calls };
}

function store(key: string, content: string) {
  mkdirSync(dirname(join(fake, "s3", key)), { recursive: true });
  writeFileSync(join(fake, "s3", key), content);
}
const stored = (key: string) => readFileSync(join(fake, "s3", key), "utf8");
const wrap = (plaintext: string) => `wrapped:${Buffer.from(plaintext).toString("base64")}\n`;
const unwrap = (key: string) =>
  Buffer.from(stored(key).replace("wrapped:", ""), "base64").toString();
const uploads = (calls: string[]) =>
  calls.filter((call) => /put-object|s3-put-new|kms.encrypt/.test(call));
const uploadedKeys = (calls: string[]) =>
  calls.flatMap((call) => call.match(/put-object .*--key (\S+)/)?.[1] ?? []);

describe("kms_decrypt", () => {
  it("decrypts with the attestation even where AWS CLI is installed", () => {
    const { status, stdout, calls } = boot("kms_decrypt wrapped:YWJj", {
      AWS_NODE_CLI: "/workspace/aws.ts",
    });

    expect(status).toBe(0);
    expect(calls).toEqual(["node /workspace/aws.ts kms-decrypt wrapped:YWJj"]);
    // The LUKS password file is these bytes: base64 and one newline
    expect(stdout).toBe("YWJj\n");
  });

  it("fails with the attested call, without a plain one", () => {
    const { status, stdout, calls } = boot("kms_decrypt wrapped:YWJj", { FAIL_DECRYPT: "1" });

    expect(status).not.toBe(0);
    expect(stdout).toBe("");
    expect(calls).toEqual(["node /app/packages/nitro-nsm/aws.ts kms-decrypt wrapped:YWJj"]);
  });

  it("gets the base64 plaintext and one newline from aws.ts", async () => {
    const plaintext = Buffer.from("password");
    vi.doMock("@idos/nitro-nsm/kms-decrypt.ts", () => ({ kmsDecrypt: async () => plaintext }));
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const argv = process.argv;
    process.argv = ["node", "aws.ts", "kms-decrypt", "Y2lwaGVydGV4dA=="];
    try {
      await import("@idos/nitro-nsm/aws.ts");

      // console.log adds the newline
      expect(log.mock.calls).toEqual([[plaintext.toString("base64")]]);
    } finally {
      process.argv = argv;
      log.mockRestore();
      vi.doUnmock("@idos/nitro-nsm/kms-decrypt.ts");
    }
  });
});

describe("facesign boot secrets", () => {
  const pem = { type: "pkcs8", format: "pem" } as const;
  const spki = { type: "spki", format: "pem" } as const;
  const facetec = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwt = generateKeyPairSync("ec", { namedCurve: "secp521r1" });
  const facetecPem = facetec.privateKey.export(pem);
  const jwtPem = jwt.privateKey.export({ type: "sec1", format: "pem" });

  function storeAll() {
    store(FACETEC_ENC, wrap(facetecPem as string));
    store(FACETEC_PUBLIC, facetec.publicKey.export(spki) as string);
    store(JWT_ENC, wrap(jwtPem as string));
    store(JWT_PUBLIC, jwt.publicKey.export(spki) as string);
  }

  it("starts from the existing secrets without an encrypt or an upload", () => {
    storeAll();

    const { status, calls } = boot(FACESIGN);

    expect(status).toBe(0);
    expect(uploads(calls)).toEqual([]);
    expect(readFileSync(join(fake, "cwd/facetec.txt"), "utf8")).toBe(
      (facetecPem as string).replaceAll("\n", ""),
    );
    expect(readFileSync(join(fake, "cwd/jwt_token_private.pem"), "utf8")).toBe(jwtPem);
  });

  it("generates a matching pair once and publishes the public half first", () => {
    const { status, calls } = boot(FACESIGN);

    expect(status).toBe(0);
    expect(uploadedKeys(calls)).toEqual([FACETEC_PUBLIC, FACETEC_ENC, JWT_PUBLIC, JWT_ENC]);
    for (const call of calls.filter((line) => line.includes("put-object"))) {
      expect(call).toContain("--if-none-match *");
    }
    for (const [privateKey, publicKey] of [
      [FACETEC_ENC, FACETEC_PUBLIC],
      [JWT_ENC, JWT_PUBLIC],
    ] as const) {
      expect(createPublicKey(createPrivateKey(unwrap(privateKey))).export(spki)).toBe(
        createPublicKey(stored(publicKey)).export(spki),
      );
    }
    expect(unwrap(FACETEC_ENC)).toMatch(/^-----BEGIN PRIVATE KEY-----/);
    expect(createPrivateKey(unwrap(FACETEC_ENC)).asymmetricKeyDetails?.modulusLength).toBe(2048);
    expect(unwrap(JWT_ENC)).toMatch(/^-----BEGIN EC PRIVATE KEY-----/);
    expect(createPrivateKey(unwrap(JWT_ENC)).asymmetricKeyDetails?.namedCurve).toBe("secp521r1");
  });

  it.each([
    ["with its public half in place", true],
    ["with its public half missing", false],
  ])("never replaces a key it couldn't download, %s", (_, published) => {
    storeAll();
    const before = [FACETEC_ENC, JWT_ENC, JWT_PUBLIC].map(stored);
    if (!published) {
      rmSync(join(fake, "s3", FACETEC_PUBLIC));
    }

    const { status, calls } = boot(FACESIGN, { FAIL_GET: "1" });

    expect(status).not.toBe(0);
    expect(uploadedKeys(calls)).toEqual(
      published ? [FACETEC_PUBLIC] : [FACETEC_PUBLIC, FACETEC_ENC],
    );
    expect([FACETEC_ENC, JWT_ENC, JWT_PUBLIC].map(stored)).toEqual(before);
    expect(existsSync(secrets) ? readdirSync(secrets) : []).toEqual([]);
  });

  it("doesn't upload the private key when the public upload fails", () => {
    const { status, calls } = boot(FACESIGN, { FAIL_PUT: FACETEC_PUBLIC });

    expect(status).not.toBe(0);
    expect(uploadedKeys(calls)).toEqual([FACETEC_PUBLIC]);
    expect(existsSync(secrets)).toBe(false);
  });

  it("stops when the private upload fails", () => {
    const { status, calls } = boot(FACESIGN, { FAIL_PUT: FACETEC_ENC });

    expect(status).not.toBe(0);
    expect(uploadedKeys(calls)).toEqual([FACETEC_PUBLIC, FACETEC_ENC]);
    expect(existsSync(secrets)).toBe(false);
  });

  it("stops when the key can't be generated", () => {
    const { status, calls } = boot("generate_once facesign key.pem kms-key false key_public.pem");

    expect(status).not.toBe(0);
    expect(uploads(calls)).toEqual([]);
  });

  it.each([FACETEC_ENC, JWT_ENC])("stops when %s doesn't decode", (key) => {
    storeAll();
    store(key, "wrapped:%%%\n");

    expect(boot(FACESIGN).status).not.toBe(0);
  });
});

describe("enclave boot secrets", () => {
  it("makes the same calls through aws.ts, without AWS CLI", () => {
    rmSync(join(fake, "bin/aws"));
    // macOS ships LibreSSL, which can't generate an Ed25519 key
    command("openssl", '#!/bin/bash\necho "$1-output"\n');

    const { status, calls } = boot(ENCLAVE);

    const cli = "node /app/packages/nitro-nsm/aws.ts";
    const signingKey = Buffer.from("genpkey-output\n").toString("base64");
    expect(status).toBe(0);
    expect(calls).toEqual([
      `${cli} s3-get bucket enclave/fle_master_key.enc fle_master_key.enc`,
      `${cli} kms-encrypt fle-key rand-output`,
      `${cli} s3-put-new bucket enclave/fle_master_key.enc fle_master_key.enc`,
      `${cli} kms-decrypt wrapped:rand-output`,
      `${cli} s3-get bucket enclave/signing_key.enc signing_key.enc`,
      `${cli} kms-encrypt signing-key ${signingKey}`,
      `${cli} s3-put-new bucket enclave/signing_key.enc signing_key.enc`,
      `${cli} kms-decrypt wrapped:${signingKey}`,
    ]);
    expect(readdirSync(secrets).sort()).toEqual(["fle_master_key", "signing_key"]);
  });
});
