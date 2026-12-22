import { afterEach, expect, it, vi } from "vitest";
import { readOnReopen } from "./polling";

afterEach(() => { vi.useRealTimers(); });

it("reads settings from a delayed core without replaying successful requests", async () => {
  vi.useFakeTimers();
  const settings = vi.fn().mockRejectedValueOnce(new Error("starting")).mockResolvedValue("ready");
  const status = vi.fn().mockResolvedValue("active");
  const result = Promise.all([settings, status].map((read) => readOnReopen(read, () => true)));
  await vi.runAllTimersAsync();
  expect(await result).toEqual(["ready", "active"]);
  expect(settings).toHaveBeenCalledTimes(2);
  expect(status).toHaveBeenCalledTimes(1);
});

it("abandons pending reads when the window is closed", async () => {
  vi.useFakeTimers();
  let open = true;
  const read = vi.fn().mockRejectedValue(new Error("offline"));
  const result = expect(readOnReopen(read, () => open)).rejects.toThrow("offline");
  await vi.advanceTimersByTimeAsync(50);
  open = false;
  await vi.runAllTimersAsync();
  await result;
  expect(read).toHaveBeenCalledTimes(1);
});
