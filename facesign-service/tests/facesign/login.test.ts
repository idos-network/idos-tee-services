// biome-ignore-all lint/suspicious/noExplicitAny: Test files often need any
import jwt from "jsonwebtoken";
import { ObjectId } from "mongodb";
import request from "supertest";
import * as db from "../../providers/db.ts";
import * as logs from "../../utils/logger-context.ts";
import { app } from "../utils/app.ts";
import { GROUP_NAME, publicKey } from "../utils/helper.ts";
import {
  processRequestErrorHandler,
  processRequestHandler,
  requestCapture,
  searchHandler,
  sessionStartHandler,
} from "../utils/msw-handlers.ts";
import { server } from "../utils/msw-server.ts";

describe("FaceSign/Login API", () => {
  it("return new session", async () => {
    server.use(sessionStartHandler("mock-session-result-blob"));

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    expect(response.status).toBe(200);
    expect(response.body.responseBlob).toBe("mock-session-result-blob");
    expect(response.body.sessionStart).toBe(true);
  });

  it("fail with error", async () => {
    server.use(processRequestErrorHandler(500, "Server error"));

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    expect(response.status).toBe(500);
    expect(response.body).toEqual({
      success: false,
      didError: true,
      errorMessage: "FaceTec API Error in enrollment3d, status code: 500",
      methodName: "enrollment3d",
    });
  });

  it("new user", async () => {
    const launchId = crypto.randomUUID();

    server.use(
      processRequestHandler({
        success: true,
        result: { livenessProven: true },
        didError: false,
        launchId,
        responseBlob: "mock-scan-result-blob",
      }),
      searchHandler([]),
    );

    const insertMemberSpy = vi.spyOn(db, "insertMember").mockResolvedValue({
      acknowledged: true,
      insertedId: new ObjectId(),
    });

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      didError: false,
      userId: expect.any(String),
      responseBlob: "mock-scan-result-blob",
      result: { livenessProven: true },
      success: true,
      newUser: true,
      newUserConfirmationToken: expect.any(String),
    });

    // Verify the JWT token
    const decoded = jwt.verify(response.body.newUserConfirmationToken, publicKey, {
      algorithms: ["ES512"],
    });
    expect(decoded.sub).toBe(response.body.userId);

    expect(writeLogSpy).toHaveBeenCalledWith("facesign_login", {
      userId: response.body.userId,
    });

    expect(writeLogSpy).toHaveBeenCalledWith("facesign_user_pending_confirmation", {
      userId: response.body.userId,
      launchId,
    });

    expect(insertMemberSpy).not.toHaveBeenCalled();

    // Verify FaceTec API calls
    const processRequest = requestCapture.getLastByEndpoint("/process-request");
    expect(processRequest?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      requestBlob: "test-face-scan",
      storeAuditTrailImages: false,
      storeIdImage: false,
    });

    const searchRequest = requestCapture.getLastByEndpoint("/3d-db/search");
    expect(searchRequest?.body).toMatchObject({
      externalDatabaseRefID: response.body.userId,
      groupName: GROUP_NAME,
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

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      errorMessage: "Liveness check or enrollment 3D failed and was not processed.",
      success: false,
      didError: true,
      responseBlob: "mock-scan-result-blob",
      result: { livenessProven: false },
    });

    expect(writeLogSpy).toHaveBeenCalledWith("facesign_login", {
      userId: expect.any(String),
    });

    expect(writeLogSpy).toHaveBeenCalledWith("enrollment3d_recoverable_error", {
      success: false,
      launchId: expect.any(String),
      error: "Liveness check or enrollment 3D failed and was not processed.",
      result: {
        livenessProven: false,
      },
      didError: true,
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

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});
    const oldestSpy = vi.spyOn(db, "getOldestFaceSignUserId").mockResolvedValue(resultId);

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    // Verify the JWT token
    const decoded = jwt.verify(response.body.userAttestmentToken, publicKey, {
      algorithms: ["ES512"],
    });
    expect(decoded.sub).toBe(resultId);

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      userId: resultId,
      responseBlob: "mock-scan-result-blob",
      success: true,
      didError: false,
      newUser: false,
      result: { livenessProven: true },
      userAttestmentToken: expect.any(String),
    });

    expect(oldestSpy).not.toHaveBeenCalledWith([resultId]);

    expect(writeLogSpy).toHaveBeenCalledWith("group_resolution_existing_user", {
      count: 1,
      groupName: "pinocchio-users",
      process: "facesign",
      resolvedUserId: resultId,
      userId: expect.any(String),
      launchId: expect.any(String),
      matchedUserIds: [resultId],
      minMatchLevel: 15,
    });

    expect(db.insertMember).not.toHaveBeenCalled();
  });

  it("duplicate (more than 1, choose oldest)", async () => {
    const resultId = crypto.randomUUID();
    const resultId2 = crypto.randomUUID();
    const resultId3 = crypto.randomUUID();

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
        { identifier: resultId3, matchLevel: 15 },
      ]),
    );

    const insertMemberSpy = vi.spyOn(db, "insertMember").mockResolvedValue({
      acknowledged: true,
      insertedId: new ObjectId(),
    });

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const oldestSpy = vi.spyOn(db, "getOldestFaceSignUserId").mockResolvedValue(resultId3);

    const response = await request(app).post("/facesign").send({
      requestBlob: "test-face-scan",
    });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      userId: resultId3, // 3 is the oldest (because it was returned by getOldestFaceSignUserId)
      responseBlob: "mock-scan-result-blob",
      success: true,
      result: { livenessProven: true },
      didError: false,
      newUser: false,
      userAttestmentToken: expect.any(String),
    });

    // Verify the JWT token
    const decoded = jwt.verify(response.body.userAttestmentToken, publicKey, {
      algorithms: ["ES512"],
    });
    expect(decoded.sub).toBe(resultId3);

    expect(db.insertMember).not.toHaveBeenCalled();

    expect(writeLogSpy).toHaveBeenCalledWith("group_resolution_ffr_resolved", {
      count: 3,
      groupName: "pinocchio-users",
      process: "facesign",
      resolvedUserId: resultId3,
      userId: expect.any(String),
      launchId: expect.any(String),
      matchedUserIds: [resultId, resultId2, resultId3],
      minMatchLevel: 15,
    });

    expect(oldestSpy).toHaveBeenCalledWith([resultId, resultId2, resultId3]);
    expect(insertMemberSpy).not.toHaveBeenCalled();

    // Verify FaceTec API calls
    const searchRequest = requestCapture.getLastByEndpoint("/3d-db/search");
    expect(searchRequest?.body).toMatchObject({
      externalDatabaseRefID: expect.any(String),
      groupName: GROUP_NAME,
      minMatchLevel: 15,
    });
  });
});
