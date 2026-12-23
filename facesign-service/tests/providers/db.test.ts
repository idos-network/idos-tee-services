import { describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  clientEncryptionCtor: vi.fn(),
  getKeyByAltName: vi.fn(
    async (_alias: string): Promise<{ _id: string } | null> => ({ _id: "data-key-id" }),
  ),
  createDataKey: vi.fn(async () => "data-key-id"),
}));

vi.mock("mongodb", () => {
  class Binary {
    buffer: Buffer;
    sub_type: number;
    constructor(buf: Buffer, subType: number) {
      this.buffer = buf;
      this.sub_type = subType;
    }
  }

  return {
    Binary,
    MongoServerError: class extends Error {},
    MongoClient: class {
      connect = async () => {};
      db = () => ({
        listCollections: () => ({ toArray: async () => [{ name: "__keyVault" }] }),
        createCollection: async () => {},
        collection: () => ({ createIndex: async () => {} }),
      });
    },
    ClientEncryption: class {
      constructor(...args: unknown[]) {
        h.clientEncryptionCtor(...args);
      }
      getKeyByAltName = h.getKeyByAltName;
      createDataKey = h.createDataKey;
      encrypt = async (value: string) => Buffer.from(value);
      decrypt = async (value: { buffer: Buffer }) => value.buffer;
    },
  };
});

const { Binary } = await import("mongodb");
// setup.ts mocks providers/db.ts for the route tests; this file wants the real one.
// Fresh on every call: db.ts memoizes the ClientEncryption and the data key id.
async function importDb() {
  vi.resetModules();
  return vi.importActual<typeof import("../../providers/db.ts")>("../../providers/db.ts");
}

const { connectDB } = await importDb();

describe("data key", () => {
  it("is opened with the local master key only, without AWS credentials", async () => {
    const { connectDB } = await importDb();
    await connectDB();

    expect(h.clientEncryptionCtor).toHaveBeenCalledOnce();
    const options = h.clientEncryptionCtor.mock.calls[0]?.[1];
    expect(options.kmsProviders).toEqual({ local: { key: Buffer.alloc(96, 1) } });
    expect(options).not.toHaveProperty("credentialProviders");
    expect(h.getKeyByAltName).toHaveBeenCalledExactlyOnceWith("fle-images-encryption-v2");
  });

  it("is never created here", async () => {
    h.getKeyByAltName.mockResolvedValueOnce(null);
    const { connectDB } = await importDb();

    await expect(connectDB()).rejects.toThrow("does not exist");
    expect(h.createDataKey).not.toHaveBeenCalled();
  });
});

describe("decrypt", () => {
  const ciphertext = Buffer.from("ciphertext");

  // The stored shape depends on how the document round-tripped through the
  // driver, so decrypt() has to take all of them.
  it.each([
    ["Binary", () => new Binary(ciphertext, 6)],
    ["a BSON Binary that lost its class", () => ({ type: 6, data: [...ciphertext] })],
    ["Buffer", () => ciphertext],
    ["base64 string", () => ciphertext.toString("base64")],
    [
      "extended JSON",
      () => ({ $binary: { base64: ciphertext.toString("base64"), subType: "06" } }),
    ],
  ])("accepts %s", async (_shape, build) => {
    const { decrypt } = await connectDB();

    expect((await decrypt<Buffer>(build())).toString()).toBe("ciphertext");
  });

  it("rejects a shape it cannot read", async () => {
    const { decrypt } = await connectDB();

    await expect(decrypt({ nope: true })).rejects.toThrow("Invalid encrypted payload format");
  });
});
