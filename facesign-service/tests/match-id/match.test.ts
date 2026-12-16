// biome-ignore-all lint/suspicious/noExplicitAny: Test files often need any
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import * as logs from "../../utils/logger-context.ts";
import { app } from "../utils/app.ts";
import { relayAuthorizationHeader } from "../utils/helper.ts";
import { match3d2dIdHandler, requestCapture } from "../utils/msw-handlers.ts";
import { server } from "../utils/msw-server.ts";

describe("Match ID document API", () => {
  it("image match (level 7) - success", async () => {
    server.use(
      match3d2dIdHandler({
        success: true,
        result: { matchLevel: 7 },
        didError: false,
      }),
    );

    const writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});

    const response = await request(app)
      .post("/relay/match-id-doc")
      .set(relayAuthorizationHeader())
      .send({
        userId: "test-user-id",
        image: "test-image",
        minMatchLevel: 7,
      });

    expect(response.status).toBe(201);
    expect(response.body).toEqual({
      didError: false,
      launchId: expect.any(String),
      result: { matchLevel: 7 },
      success: true,
    });

    expect(writeLogSpy).toHaveBeenCalledWith("match_id_request", {
      userId: "test-user-id",
      minMatchLevel: 7,
    });

    // Verify FaceTec API calls
    const match3d2dId = requestCapture.getLastByEndpoint("/match-3d-2d-3rdparty-idphoto");
    expect(match3d2dId?.body).toMatchObject({
      externalDatabaseRefID: "test-user-id",
      image: "test-image",
      minMatchLevel: 7,
    });
  });
});
