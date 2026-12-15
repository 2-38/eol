import { afterEach, expect, it, vi } from "vitest";
import { fetchCachedJson } from "../src/cache.js";

afterEach(() => vi.unstubAllGlobals());

it("recovers from unreadable edge JSON even when the replacement cannot be cached", async () => {
  const url = "https://example.test/releases";
  const put = vi.fn().mockRejectedValue(new Error("cache unavailable"));
  const match = vi.fn().mockResolvedValue(new Response("{"));
  const origin = vi.fn().mockResolvedValue(Response.json([{ cycle: "22" }]));
  vi.stubGlobal("caches", { default: { match, put } });
  vi.stubGlobal("fetch", origin);

  const result = await fetchCachedJson(url, { ttlSeconds: 120 });

  expect(result).toEqual({ ok: true, status: 200, data: [{ cycle: "22" }], cacheHit: false });
  expect(match).toHaveBeenCalledOnce();
  expect(origin).toHaveBeenCalledOnce();
  expect(put).toHaveBeenCalledOnce();
  const [key, replacement] = put.mock.calls[0];
  expect(key.url).toBe(url);
  expect(replacement.headers.get("Cache-Control")).toBe("public, s-maxage=120");
  expect(await replacement.json()).toEqual(result.data);
});
