import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import jwt from "jsonwebtoken";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import * as loggerContext from "../utils/logger-context.ts";

const { privateKey, publicKey } = generateKeyPairSync("ec", {
  namedCurve: "secp521r1",
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
});

vi.mock("fs", async () => {
  const actualFs = await vi.importActual<typeof import("fs")>("fs");

  return {
    ...actualFs,
    readFileSync: vi.fn(() => publicKey),
  };
});

// Mock modules before importing the app
vi.mock("../providers/db.ts", () => ({
  fetchOrCreateFaceSignEntropy: vi.fn(),
  consumeTokenId: vi.fn(async () => true),
  releaseTokenId: vi.fn(async () => {}),
}));

import * as db from "../providers/db.ts";

import expressApp from "../server.ts";

// supertest's own app.listen(0) binds [::] but connects to 127.0.0.1: on macOS another process can
// hold 127.0.0.1 on the same port, and a request then lands there (random 404s).
const app = createServer(expressApp).listen(0, "127.0.0.1").unref();

describe("FaceSign Entropy API", () => {
  it("missing token", async () => {
    const response = await request(app).post("/facesign/entropy").send({});

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Token is required" });
  });

  it("new user no entropy", async () => {
    const entropySpy = vi.spyOn(db, "fetchOrCreateFaceSignEntropy").mockResolvedValue({
      insert: true,
      entropy: "mock test entropy",
    });

    const userId = crypto.randomUUID();
    const token = jwt.sign(
      {
        sub: userId,
        jti: crypto.randomUUID(),
      },
      privateKey,
      {
        algorithm: "ES512",
        audience: "entropy-service",
      },
    );

    const writeLogSpy = vi.spyOn(loggerContext, "writeLog");

    const response = await request(app).post("/facesign/entropy").send({
      token,
    });

    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      faceSignUserId: userId,
      entropy: "mock test entropy",
    });

    expect(entropySpy).toHaveBeenCalledWith(userId);
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_request");
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_created", {
      userId,
      ip: expect.any(String),
    });
  });

  it("user with existing entropy", async () => {
    const entropySpy = vi.spyOn(db, "fetchOrCreateFaceSignEntropy").mockResolvedValue({
      insert: false,
      entropy: "mock test entropy",
    });

    const userId = crypto.randomUUID();
    const token = jwt.sign(
      {
        sub: userId,
        jti: crypto.randomUUID(),
      },
      privateKey,
      {
        algorithm: "ES512",
        audience: "entropy-service",
      },
    );

    const writeLogSpy = vi.spyOn(loggerContext, "writeLog");

    const response = await request(app).post("/facesign/entropy").send({
      token,
    });

    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      faceSignUserId: userId,
      entropy: "mock test entropy",
    });

    expect(entropySpy).toHaveBeenCalledWith(userId);
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_request");
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_fetched", {
      userId,
      ip: expect.any(String),
    });
  });

  it("invalid token", async () => {
    const writeLogSpy = vi.spyOn(loggerContext, "writeLog");

    const response = await request(app).post("/facesign/entropy").send({
      token: "invalid-token",
    });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Invalid token" });

    expect(writeLogSpy).toHaveBeenCalledWith("entropy_request");
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_error_invalid_token", {
      error: expect.any(Error),
    });
  });

  it("rejects confirmation token (no entropy-service audience)", async () => {
    const entropySpy = vi.spyOn(db, "fetchOrCreateFaceSignEntropy");
    entropySpy.mockClear();
    const token = jwt.sign({ sub: crypto.randomUUID(), action: "confirmation" }, privateKey, {
      algorithm: "ES512",
    });

    const response = await request(app).post("/facesign/entropy").send({ token });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Invalid token" });
    expect(entropySpy).not.toHaveBeenCalled();
  });

  it("rejects token without jti", async () => {
    const token = jwt.sign({ sub: crypto.randomUUID() }, privateKey, {
      algorithm: "ES512",
      audience: "entropy-service",
    });

    const response = await request(app).post("/facesign/entropy").send({ token });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Invalid token" });
  });

  it("rejects replayed token", async () => {
    vi.spyOn(db, "consumeTokenId").mockResolvedValueOnce(false);
    const entropySpy = vi.spyOn(db, "fetchOrCreateFaceSignEntropy");
    entropySpy.mockClear();
    const token = jwt.sign({ sub: crypto.randomUUID(), jti: crypto.randomUUID() }, privateKey, {
      algorithm: "ES512",
      audience: "entropy-service",
    });

    const response = await request(app).post("/facesign/entropy").send({ token });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Token already used" });
    expect(entropySpy).not.toHaveBeenCalled();
  });

  it("releases the token when the entropy fetch fails", async () => {
    vi.spyOn(db, "fetchOrCreateFaceSignEntropy").mockRejectedValueOnce(new Error("db down"));
    const jti = crypto.randomUUID();
    const token = jwt.sign({ sub: crypto.randomUUID(), jti }, privateKey, {
      algorithm: "ES512",
      audience: "entropy-service",
    });

    const response = await request(app).post("/facesign/entropy").send({ token });

    expect(response.status).toBe(500);
    expect(db.releaseTokenId).toHaveBeenCalledWith(jti);
  });

  it("expired token", async () => {
    const userId = crypto.randomUUID();
    const token = jwt.sign(
      {
        sub: userId,
        jti: crypto.randomUUID(),
        iat: Math.floor(Date.now() / 1000) - 60, // Issued 60 seconds ago
      },
      privateKey,
      {
        algorithm: "ES512",
        audience: "entropy-service",
      },
    );

    const writeLogSpy = vi.spyOn(loggerContext, "writeLog");

    const response = await request(app).post("/facesign/entropy").send({
      token,
    });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: "Token already expired" });

    expect(writeLogSpy).toHaveBeenCalledWith("entropy_request");
    expect(writeLogSpy).toHaveBeenCalledWith("entropy_error_too_old", {
      iat: expect.any(Number),
      now: expect.any(Number),
    });
  });
});
