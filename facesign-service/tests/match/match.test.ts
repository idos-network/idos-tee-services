// biome-ignore-all lint/suspicious/noExplicitAny: Test files often need any
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import * as logs from "../../utils/logger-context.ts";
import { app } from "../utils/app.ts";
import { relayAuthorizationHeader } from "../utils/helper.ts";
import {
  processRequestErrorHandler,
  processRequestHandler,
  requestCapture,
  sessionStartHandler,
} from "../utils/msw-handlers.ts";
import { server } from "../utils/msw-server.ts";

describe("Match API", () => {
  it("return new session", async () => {
    server.use(sessionStartHandler("mock-session-result-blob"));

    const response = await request(app).post("/relay/match").set(relayAuthorizationHeader()).send({
      requestBlob: "test-face-scan",
      userId: "test-user-id",
    });

    expect(response.status).toBe(200);
    expect(response.body.responseBlob).toBe("mock-session-result-blob");
  });

  it("user match (level 15)", async () => {
    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true, matchLevel: 15 },
        didError: false,
        responseBlob: "mock-scan-result-blob",
      }),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app).post("/relay/match").set(relayAuthorizationHeader()).send({
      requestBlob: "test-face-scan",
      userId: "test-user-id",
      storeSelfie: true,
    });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      didError: false,
      responseBlob: "mock-scan-result-blob",
      result: { livenessProven: true, matchLevel: 15 },
      success: true,
      selfieImageId: expect.any(String),
    });

    expect(writeLogSpy).toHaveBeenCalledWith("match_request", {
      userId: "test-user-id",
      storeSelfie: true,
    });

    expect(writeLogSpy).toHaveBeenCalledWith("match_3d_3d_done", {
      identifier: "test-user-id",
      matchLevel: 15,
      selfieImageId: expect.any(String),
    });

    // Verify FaceTec API calls
    const processRequest = requestCapture.getLastByEndpoint("/process-request");
    expect(processRequest?.body).toMatchObject({
      externalDatabaseRefID: "test-user-id",
      requestBlob: "test-face-scan",
    });
  });

  it("failing liveness", async () => {
    server.use(
      processRequestHandler({
        success: false,
        result: { livenessProven: false },
        didError: false,
        responseBlob: "invalid-result-blob",
      }),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app).post("/relay/match").set(relayAuthorizationHeader()).send({
      requestBlob: "test-face-scan",
      userId: "test-user-id",
    });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      errorMessage: "Liveness check or enrollment 3D failed and was not processed.",
      success: false,
      didError: false,
      responseBlob: "invalid-result-blob",
      result: { livenessProven: false },
    });

    expect(writeLogSpy).toHaveBeenCalledWith("match_3d_3d_failed", {
      success: false,
      userId: "test-user-id",
      result: { livenessProven: false },
    });
  });

  it("liveness done, but no match", async () => {
    server.use(
      processRequestHandler({
        success: false,
        result: { livenessProven: true },
        didError: false,
        responseBlob: "invalid-result-blob",
      }),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app).post("/relay/match").set(relayAuthorizationHeader()).send({
      requestBlob: "test-face-scan",
      userId: "test-user-id",
    });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      errorMessage: "Liveness check or enrollment 3D failed and was not processed.",
      success: false,
      didError: false,
      responseBlob: "invalid-result-blob",
      result: { livenessProven: true },
    });

    expect(writeLogSpy).toHaveBeenCalledWith("match_3d_3d_failed", {
      success: false,
      userId: "test-user-id",
      result: { livenessProven: true },
    });
  });

  it("match error", async () => {
    server.use(processRequestErrorHandler(500, "Some unexpected error"));

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app).post("/relay/match").set(relayAuthorizationHeader()).send({
      requestBlob: "test-face-scan",
      userId: "test-user-id",
    });

    expect(response.status).toBe(500);
    expect(response.body).toEqual({
      didError: true,
      errorMessage: "FaceTec API Error in match3d3d, status code: 500",
      methodName: "match3d3d",
      success: false,
    });

    expect(writeLogSpy).toHaveBeenCalledWith("facetec_api_error", {
      methodName: "match3d3d",
      others: {
        userId: "test-user-id",
      },
      response: {
        body: "Some unexpected error",
        code: 500,
      },
    });
  });
});
