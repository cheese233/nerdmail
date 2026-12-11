import { describe, expect, it } from "vitest";
import { formatBytesHuman, LOCAL_ROUTES, normalizeFolder } from "../src/index.ts";

describe("client-contract helpers", () => {
  it("normalizes unknown folders to inbox", () => {
    expect(normalizeFolder("sent")).toBe("sent");
    expect(normalizeFolder("scheduled")).toBe("scheduled");
    expect(normalizeFolder("invalid")).toBe("inbox");
    expect(normalizeFolder(undefined)).toBe("inbox");
  });

  it("formats byte sizes cleanly", () => {
    expect(formatBytesHuman(512)).toBe("512 B");
    expect(formatBytesHuman(2048)).toBe("2.0 KiB");
    expect(formatBytesHuman(3 * 1024 * 1024)).toBe("3.00 MiB");
  });

  it("prefixes all routes with /local/", () => {
    for (const route of Object.values(LOCAL_ROUTES)) {
      expect(route.startsWith("/local/")).toBe(true);
    }
  });
});
