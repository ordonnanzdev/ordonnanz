import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { StatusResponse } from "./bridge/types";
import { statusApi, testingApi, type TestJobView } from "./daemonApi";
import { cancelProfileTests, clearFinishedProfileTests, clearProfileTestResult, runProfileTests, useProfileTests } from "./profileTests";

const connection: StatusResponse = {
  state: "active", profile: "current", since: 1, generation: 1,
  bytes_up: 0, bytes_down: 0, last_exit_reason: null, resolver: null,
};
const job = (id: number, status: string): TestJobView => ({
  id, kind: "url", status, created_at: 1, started_at: 1, finished_at: null, result: null, error: null,
});

function readResults() {
  function ReturnedScreen() {
    const { results, completed, running } = useProfileTests();
    return <output>{[running, completed, ...[...results.values()].map(({ status, checks }) =>
      [status, ...checks.map((check) => check.status)].join(" "))].join(" · ")}</output>;
  }
  return renderToStaticMarkup(<ReturnedScreen />);
}

afterEach(() => {
  for (const profile of ["first", "second"]) clearProfileTestResult(profile);
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("background profile tests", () => {
  it("runs the next profile without a mounted screen and retains both outcomes", async () => {
    vi.useFakeTimers();
    vi.spyOn(statusApi, "status").mockResolvedValue(connection);
    const create = vi.spyOn(testingApi, "create")
      .mockResolvedValueOnce(job(1, "running"))
      .mockResolvedValueOnce(job(2, "fail"));
    vi.spyOn(testingApi, "get").mockResolvedValue(job(1, "pass"));

    const background = runProfileTests({
      profiles: ["first", "second"], mode: "url", url: "https://example.com", dns: "",
      connection, networkPath: "vpn",
    });
    clearFinishedProfileTests(["first", "second"]);
    expect(readResults()).toContain("true · 0 · running · queued");
    await vi.runAllTimersAsync();
    await background;

    expect(create.mock.calls.map(([request]) => [request.profile, request.network_path]))
      .toEqual([["first", "vpn"], ["second", "vpn"]]);
    expect(readResults()).toContain("false · 2 · finished pass · finished fail");
    clearFinishedProfileTests(["first"]);
    expect(readResults()).toContain("false · 2 · finished fail");
    expect(readResults()).not.toContain("finished pass");
  });

  it("stops the queued profile when the approved connection changes", async () => {
    vi.spyOn(statusApi, "status").mockResolvedValueOnce(connection)
      .mockResolvedValueOnce({ ...connection, generation: 2 });
    const create = vi.spyOn(testingApi, "create").mockResolvedValue(job(1, "pass"));

    await runProfileTests({
      profiles: ["first", "second"], mode: "ping", url: "", dns: "", connection, networkPath: "vpn",
    });

    expect(create).toHaveBeenCalledTimes(1);
    expect(readResults()).toContain("false · 1 · finished pass · interrupted");
  });

  it("cancels the daemon job and skips remaining profiles after explicit cancellation", async () => {
    vi.useFakeTimers();
    vi.spyOn(statusApi, "status").mockResolvedValue(connection);
    const create = vi.spyOn(testingApi, "create").mockResolvedValue(job(1, "running"));
    const cancel = vi.spyOn(testingApi, "cancel").mockResolvedValue(job(1, "cancelled"));

    const background = runProfileTests({
      profiles: ["first", "second"], mode: "url", url: "", dns: "", connection, networkPath: "vpn",
    });
    await vi.advanceTimersByTimeAsync(0);
    cancelProfileTests();
    await vi.runAllTimersAsync();
    await background;

    expect(cancel).toHaveBeenCalledWith(1);
    expect(create).toHaveBeenCalledTimes(1);
    expect(readResults()).toContain("false · 0 · cancelled · cancelled");
  });
});
