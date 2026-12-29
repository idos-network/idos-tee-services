import request from "supertest";
import * as logs from "../utils/logger-context.ts";
import { app } from "./utils/app.ts";

describe("Invalid request body", () => {
  let writeLogSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    writeLogSpy = vi.spyOn(logs, "writeLog").mockImplementation(() => {});
  });

  it.each(["/facesign", "/facesign/confirmation", "/relay/liveness"])(
    "%s answers 400 to malformed JSON and doesn't log the body",
    async (path) => {
      const response = await request(app)
        .post(path)
        .set("Content-Type", "application/json")
        .send('{"requestBlob":"face-data');

      expect(response.status).toBe(400);
      expect(response.body).toEqual({ errorMessage: "Invalid request body" });
      expect(writeLogSpy.mock.calls).toEqual([
        ["invalid_request_body", { type: "entity.parse.failed", status: 400 }],
      ]);
    },
  );

  it.each(["/facesign", "/facesign/confirmation"])(
    "%s answers 400 to a body that isn't JSON",
    async (path) => {
      const response = await request(app).post(path).type("form").send("requestBlob=x");

      expect(response.status).toBe(400);
      expect(response.body).toEqual({ errorMessage: "Invalid request body" });
      expect(writeLogSpy.mock.calls).toEqual([
        ["invalid_request_body", { type: "body.missing", status: 400 }],
      ]);
    },
  );
});
