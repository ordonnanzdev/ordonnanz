import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../i18n";
import { ThemeProvider } from "../theme";
import type { SystemMonitoringResponse } from "../daemonApi";
import { MonitoringScreen, formatUptime, processRoleLabel, roleUptimeSeconds } from "./MonitoringScreen";

const sample: SystemMonitoringResponse = {
  platform: "macos",
  hostname: "test-mac",
  generated_at: 1765800000,
  storage: {
    profiles_dir: "/Users/test/.config/ordonnanz/profiles",
    state_dir: "/Users/test/.local/state/ordonnanz",
    total_bytes: 2048,
    config_bytes: 1024,
    config_files: 1,
    locations: [
      { category: "profiles", label: "Profile configurations", path: "/Users/test/.config/ordonnanz/profiles", bytes: 1024, files: 1, exists: true },
      { category: "rule-sets", label: "Cached rule-sets", path: "/Users/test/.local/state/ordonnanz/rule-sets", bytes: 512, files: 2, exists: true, note: "directory walk truncated" },
      { category: "daemon-state", label: "Daemon state", path: "/Users/test/.local/state/ordonnanz/daemon-state.json", bytes: 512, files: 1, exists: true },
    ],
    files: [
      { category: "profile", name: "work.ordn", path: "/Users/test/.config/ordonnanz/profiles/work.ordn", bytes: 1024, modified_at: 1765800000 },
      { category: "daemon-state", name: "daemon-state.json", path: "/Users/test/.local/state/ordonnanz/daemon-state.json", bytes: 512, modified_at: 1765800000 },
    ],
  },
  processes: [
    {
      pid: 101, ppid: 1, name: "ordonnanzd", role: "daemon",
      executable: "/Applications/ordonnanz.app/Contents/MacOS/ordonnanzd",
      executable_bytes: 9158896, state: "S", cpu_percent: 2.5, memory_bytes: 48 * 1024 * 1024,
      virtual_memory_bytes: null, disk_read_bytes: null, disk_write_bytes: null,
      gpu_percent: null, uptime_secs: 125, notes: ["disk read/write counters unavailable on this platform"],
    },
    {
      pid: 201, ppid: 1, name: "ordonnanz-desktop", role: "desktop",
      executable: "/Applications/ordonnanz.app/Contents/MacOS/ordonnanz-desktop",
      executable_bytes: 8899232, state: "S", cpu_percent: 12.5, memory_bytes: 128 * 1024 * 1024,
      virtual_memory_bytes: null, disk_read_bytes: 2048, disk_write_bytes: 4096,
      gpu_percent: 15.5, uptime_secs: 3725, notes: [],
    },
    {
      pid: 202, ppid: 201, name: "WebKitHelper", role: "helper",
      executable: "/usr/libexec/WebKitHelper", executable_bytes: null, state: "S",
      cpu_percent: 0.5, memory_bytes: 32 * 1024 * 1024, virtual_memory_bytes: null,
      disk_read_bytes: null, disk_write_bytes: null, gpu_percent: null, uptime_secs: 60, notes: [],
    },
  ],
  gpus: [
    {
      name: "NVIDIA GeForce RTX 4090", utilization_percent: 37, memory_used_bytes: 2048 * 1024 * 1024,
      memory_total_bytes: 24564 * 1024 * 1024, source: "nvidia-smi",
    },
  ],
  total_cpu_percent: 15.5,
  total_memory_bytes: 208 * 1024 * 1024,
  notes: [
    "GPU utilization is not exposed by macOS without elevated platform counters; GPU values are reported as unavailable rather than estimated.",
    "Per-process disk read/write counters are not exposed on this platform without elevated APIs; GPU per-process counters are unavailable.",
  ],
};

describe("system monitoring screen", () => {
  it("formats roles and uptimes", () => {
    expect(processRoleLabel("tunnel-session")).toBe("Tunnel session");
    expect(processRoleLabel("daemon")).toBe("Daemon core");
    expect(processRoleLabel("desktop")).toBe("Desktop host");
    expect(processRoleLabel("helper")).toBe("Helper process");
    expect(formatUptime(125)).toBe("2m 5s");
    expect(formatUptime(3725)).toBe("1h 2m");
    expect(formatUptime(null)).toBe("—");
    expect(roleUptimeSeconds(sample.processes, "daemon")).toBe(125);
    expect(roleUptimeSeconds(sample.processes, "desktop")).toBe(3725);
    expect(roleUptimeSeconds(sample.processes, "missing")).toBeNull();
  });

  it("renders storage paths, exact config files, process resource usage, GPU and notes", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <MonitoringScreen initialData={sample} />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("System monitoring");
    expect(html).toContain("macOS");
    expect(html).toContain("test-mac");
    expect(html).toContain("1 KiB");
    expect(html).toContain("2 KiB");
    expect(html).toContain("/Users/test/.config/ordonnanz/profiles/work.ordn");
    expect(html).toContain("daemon-state.json");
    expect(html).toContain("directory walk truncated");
    expect(html).toContain("Profile storage");
    expect(html).toContain("Daemon core");
    expect(html).toContain("Desktop host");
    expect(html).toContain("Helper process");
    expect(html).toContain("/Applications/ordonnanz.app/Contents/MacOS/ordonnanzd");
    expect(html).toContain("2.5%");
    expect(html).toContain("12.5%");
    expect(html).toContain("15.5%");
    expect(html).toContain("48 MiB");
    expect(html).toContain("128 MiB");
    expect(html).toContain("2 KiB / 4 KiB");
    expect(html).toContain("NVIDIA GeForce RTX 4090");
    expect(html).toContain("nvidia-smi");
    expect(html).toContain("Core uptime");
    expect(html).toContain("App uptime");
    expect(html).toContain("Process uptime");
    expect(html).toContain("Core uptime (daemon) and app uptime (desktop host) are tracked separately");
    expect(html).toContain("2m 5s");
    expect(html).toContain("1h 2m");
    expect(html).toContain("Auto refresh every 2 seconds");
    expect(html).toContain("Refresh");
    expect(html).toContain("GPU utilization is not exposed by macOS");
    const processSection = html.slice(
      html.indexOf("Component processes"),
      html.indexOf("GPU devices"),
    );
    expect(processSection).not.toContain("GiB");
  });

  it("formats meaningful virtual memory on platforms that report it", () => {
    const html = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <MonitoringScreen
            initialData={{
              ...sample,
              platform: "linux",
              processes: sample.processes.map((process) => ({
                ...process,
                virtual_memory_bytes: 2 * 1024 * 1024 * 1024,
              })),
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(html).toContain("2 GiB");
  });

  it("renders honest unavailable and error states", () => {
    const empty = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <MonitoringScreen
            initialData={{
              ...sample,
              processes: [],
              gpus: [],
              storage: { ...sample.storage, files: [], locations: [], config_bytes: 0, config_files: 0, total_bytes: 0 },
              notes: ["GPU utilization unavailable: nvidia-smi was not found or failed"],
            }}
          />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(empty).toContain("No GPU measurements available");
    expect(empty).toContain("No configuration files found");
    expect(empty).toContain("No component processes found");
    expect(empty).toContain("nvidia-smi was not found");

    const error = renderToStaticMarkup(
      <ThemeProvider>
        <I18nProvider>
          <MonitoringScreen initialError="EMONITOR: process table unavailable" />
        </I18nProvider>
      </ThemeProvider>,
    );
    expect(error).toContain("Monitoring unavailable");
    expect(error).toContain("EMONITOR: process table unavailable");
    expect(error).toContain("Retry");
  });
});
