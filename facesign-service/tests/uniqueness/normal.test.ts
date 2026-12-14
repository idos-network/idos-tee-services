// biome-ignore-all lint/suspicious/noExplicitAny: Test files often need any

import { ObjectId } from "mongodb";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import * as db from "../../providers/db.ts";
import * as logs from "../../utils/logger-context.ts";
import { app } from "../utils/app.ts";
import { relayAuthorizationHeader } from "../utils/helper.ts";
import {
  processRequestErrorHandler,
  processRequestHandler,
  requestCapture,
  searchHandler,
  sessionStartHandler,
} from "../utils/msw-handlers.ts";
import { server } from "../utils/msw-server.ts";

describe("Uniqueness API", () => {
  it("return new session", async () => {
    server.use(sessionStartHandler("mock-session-result-blob"));

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "test-users",
      });

    expect(response.status).toBe(200);
    expect(response.body.responseBlob).toBe("mock-session-result-blob");
    expect(response.body.sessionStart).toBe(true);
  });

  it("fail with error", async () => {
    server.use(processRequestErrorHandler(500, "Server error"));

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "test-users",
      });

    expect(response.status).toBe(500);
    expect(response.body).toEqual({
      success: false,
      didError: true,
      errorMessage: "FaceTec API Error in enrollment3d, status code: 500",
      methodName: "enrollment3d",
    });
  });

  it("new user (different group and faceMap instead of vectors)", async () => {
    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true },
        didError: false,
        responseBlob: "mock-scan-result-blob",
      }),
      searchHandler([]),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "test-users",
        faceVector: false,
        storeSelfie: true,
      });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      didError: false,
      userId: expect.any(String),
      responseBlob: "mock-scan-result-blob",
      success: true,
      result: { livenessProven: true },
      selfieImageId: expect.any(String),
    });

    expect(writeLogSpy).toHaveBeenCalledWith(
      "group_resolution_new_user_enrolled",
      expect.objectContaining({
        process: "uniqueness",
        userId: response.body.userId,
        groupName: "test-users",
        minMatchLevel: 15,
      }),
    );

    // Verify FaceTec API calls
    const processRequest = requestCapture.getLastByEndpoint("/process-request");
    expect(processRequest?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      requestBlob: "test-face-scan",
      storeAsFaceVector: false,
      storeAuditTrailImages: true,
      storeIdImage: false,
    });

    const search3dDb = requestCapture.getLastByEndpoint("/3d-db/search");
    expect(search3dDb?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      groupName: "test-users",
      minMatchLevel: 15,
    });
  });

  it("failing liveness", async () => {
    server.use(
      processRequestHandler({
        success: false,
        result: { livenessProven: false },
        didError: true,
        responseBlob: "mock-scan-result-blob",
      }),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "test-users",
      });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      errorMessage: "Liveness check or enrollment 3D failed and was not processed.",
      responseBlob: "mock-scan-result-blob",
      success: false,
      didError: true,
      result: { livenessProven: false },
    });

    expect(writeLogSpy).toHaveBeenCalledWith("enrollment3d_recoverable_error", {
      success: false,
      result: {
        livenessProven: false,
      },
      launchId: expect.any(String),
      error: "Liveness check or enrollment 3D failed and was not processed.",
      didError: true,
    });
  });

  it("new user (different group and faceMap instead of vectors, minMatchLevel = 14)", async () => {
    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true },
        didError: false,
        responseBlob: "mock-scan-result-blob",
      }),
      searchHandler([]),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "test-users",
        faceVector: false,
        storeSelfie: true,
        minMatchLevel: 14,
      });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      didError: false,
      userId: expect.any(String),
      responseBlob: "mock-scan-result-blob",
      success: true,
      result: { livenessProven: true },
      selfieImageId: expect.any(String),
    });

    expect(writeLogSpy).toHaveBeenCalledWith(
      "group_resolution_new_user_enrolled",
      expect.objectContaining({
        process: "uniqueness",
        userId: response.body.userId,
        groupName: "test-users",
        minMatchLevel: 14,
      }),
    );

    // Verify FaceTec API calls
    const processRequest = requestCapture.getLastByEndpoint("/process-request");
    expect(processRequest?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      requestBlob: "test-face-scan",
      storeAsFaceVector: false,
      storeAuditTrailImages: true,
      storeIdImage: false,
    });

    const search3dDb = requestCapture.getLastByEndpoint("/3d-db/search");
    expect(search3dDb?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      groupName: "test-users",
      minMatchLevel: 14,
    });
  });

  it("duplicate (normal)", async () => {
    const resultId = crypto.randomUUID();

    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true },
        didError: false,
        responseBlob: "mock-scan-result-blob",
      }),
      searchHandler([{ identifier: resultId, matchLevel: 15 }]),
    );

    const insertMemberSpy = vi.spyOn(db, "insertMember").mockResolvedValue({
      acknowledged: true,
      insertedId: new ObjectId(),
    });

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        storeSelfie: true,
        groupName: "facesign-users",
      });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      userId: resultId,
      responseBlob: "mock-scan-result-blob",
      result: { livenessProven: true },
      success: true,
      didError: false,
      selfieImageId: expect.any(String),
    });

    // Different audit trail image ID
    expect(response.body.selfieImageId).not.toBe(response.body.userId);

    expect(writeLogSpy).toHaveBeenCalledWith(
      "group_resolution_existing_user",
      expect.objectContaining({
        process: "uniqueness",
        resolvedUserId: resultId,
        matchedUserIds: [resultId],
        count: 1,
        groupName: "facesign-users",
      }),
    );

    expect(insertMemberSpy).not.toHaveBeenCalled();
  });

  it("duplicate (error)", async () => {
    const resultId = crypto.randomUUID();
    const resultId2 = crypto.randomUUID();

    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true },
        didError: false,
        responseBlob: "mock-scan-result-blob",
      }),
      searchHandler([
        { identifier: resultId, matchLevel: 15 },
        { identifier: resultId2, matchLevel: 15 },
      ]),
    );

    const insertMemberSpy = vi.spyOn(db, "insertMember").mockResolvedValue({
      acknowledged: true,
      insertedId: new ObjectId(),
    });

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/uniqueness")
      .set(relayAuthorizationHeader())
      .send({
        requestBlob: "test-face-scan",
        groupName: "facesign-users",
      });

    expect(response.status).toBe(409);
    expect(response.body).toEqual({
      errorMessage: "Enrollment process failed, multiple users found with the same face-vector.",
    });

    expect(writeLogSpy).toHaveBeenCalledWith("group_resolution_ffr_rejected", {
      launchId: expect.any(String),
      process: "uniqueness",
      matchedUserIds: [resultId, resultId2],
      count: 2,
      userId: expect.any(String),
      groupName: "facesign-users",
      minMatchLevel: 15,
    });

    expect(insertMemberSpy).not.toHaveBeenCalled();
  });
});
