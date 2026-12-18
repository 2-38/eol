import { expect, it } from "vitest";
import { app } from "../src/index";

async function ping(id: unknown) {
  const response = await app.request("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id }),
  });
  return response.json();
}

it("rejects structured and boolean IDs without echoing them", async () => {
  for (const id of [{ nested: 1 }, [1], false]) {
    expect(await ping(id)).toMatchObject({ jsonrpc: "2.0", id: null, error: { code: -32600 } });
  }
});

it("preserves zero and string request IDs", async () => {
  for (const id of [0, "job-1"]) {
    expect(await ping(id)).toMatchObject({ jsonrpc: "2.0", id, result: {} });
  }
});
