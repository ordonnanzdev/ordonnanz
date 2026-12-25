import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { RecoveryFinding } from "../bridge/types";
import { DesktopLayoutProvider } from "../desktopLayout";
import {
  RecoveryConfirmDialog,
  describeRecoveryFinding,
} from "./RecoveryConfirmDialog";

const finding = (owner: RecoveryFinding["owner"]): RecoveryFinding => ({
  scenario: "windows-port53-conflict",
  severity: "warning",
  evidence: "A process or service is using the Windows DNS port 53 endpoint.",
  owner,
  risk: "needs_confirmation",
  action: "stop-port-owner",
  confirmation_token: "token-1",
});

describe("recovery confirmation copy", () => {
  it("describes an application holding port 53 and states that Windows discovery is unaffected", () => {
    const description = describeRecoveryFinding(
      finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 501,
        process_name: "SimpleDns",
        app_label: "Simple DNS",
      }),
    );
    expect(description.title).toBe("An application is using the DNS port");
    expect(description.kindLabel).toBe("Application");
    expect(description.ownerName).toBe("Simple DNS");
    expect(description.confirmLabel).toBe("Close app and continue");
    expect(description.summary).toContain("Simple DNS");
    expect(description.summary).toContain("127.0.0.1:53");
    expect(description.facts).toContainEqual({ label: "Process ID", value: "PID 501" });
    expect(description.facts).toContainEqual({ label: "Port", value: "127.0.0.1:53 (UDP)" });
    expect(description.willHappen).toContain("will close Simple DNS");
    expect(description.windowsDiscovery).toContain("No. Windows network discovery");
    expect(description.afterDisconnect).toContain("will not be reopened automatically");
  });

  it("describes a third-party Windows service and its temporary restore", () => {
    const description = describeRecoveryFinding(
      finding({
        transport: "tcp",
        address: "127.0.0.1:53",
        pid: 4676,
        process_name: "dnscrypt-proxy.exe",
        service_name: "dnscrypt-proxy",
        app_label: "DNSCrypt proxy",
      }),
    );
    expect(description.kindLabel).toBe("Windows service");
    expect(description.ownerName).toBe("DNSCrypt proxy");
    expect(description.confirmLabel).toBe("Stop service and continue");
    expect(description.facts).toContainEqual({ label: "Service name", value: "dnscrypt-proxy" });
    expect(description.willHappen).toContain("encrypted DNS");
    expect(description.windowsDiscovery).toContain("No. Windows network discovery");
    expect(description.afterDisconnect).toContain("restarts DNSCrypt proxy automatically");
  });

  it("names Microsoft non-discovery services and explains Windows discovery stays separate", () => {
    const description = describeRecoveryFinding(
      finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 1200,
        process_name: "svchost",
        service_name: "Dnscache",
        app_label: "DNS Client",
      }),
    );
    expect(description.kindLabel).toBe("Microsoft Windows service");
    expect(description.title).toBe("A service is using the DNS port");
    expect(description.facts).toContainEqual({ label: "Service name", value: "Dnscache" });
    expect(description.windowsDiscovery).toContain("Windows network discovery");
    expect(description.windowsDiscovery).toContain("keeps running");
    expect(description.windowsDiscovery).toContain("DNS Client");
    expect(description.afterDisconnect).toContain("restarts DNS Client automatically");
  });

  it("warns when a Microsoft discovery service such as SSDP Discovery will be interrupted", () => {
    const description = describeRecoveryFinding(
      finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 1300,
        process_name: "svchost",
        service_name: "SSDPSRV",
        app_label: "SSDP Discovery",
      }),
    );
    expect(description.kindLabel).toBe("Microsoft Windows service");
    expect(description.windowsDiscovery).toContain("Yes. SSDP Discovery is part of Windows network discovery");
    expect(description.windowsDiscovery).toContain("restarts the service after you disconnect");
  });

  it("warns when Internet Connection Sharing is affected", () => {
    const description = describeRecoveryFinding(
      finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 1400,
        process_name: "svchost",
        service_name: "SharedAccess",
        app_label: "Internet Connection Sharing (ICS)",
      }),
    );
    expect(description.kindLabel).toBe("Microsoft Windows service");
    expect(description.confirmLabel).toBe("Stop service and continue");
    expect(description.windowsDiscovery).toContain("Yes, some Windows network discovery");
    expect(description.afterDisconnect).toContain("Internet Connection Sharing (ICS)");
  });

  it("describes a macOS launchd service and updates network discovery copy", () => {
    const macFinding: RecoveryFinding = {
      ...finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 812,
        process_name: "dnscrypt-proxy",
        service_name: "com.example.dnscrypt-proxy",
      }),
      scenario: "macos-port53-conflict",
    };
    const description = describeRecoveryFinding(macFinding, "macos");
    expect(description.title).toBe("A macOS service is using the DNS port");
    expect(description.kindLabel).toBe("macOS service");
    expect(description.ownerName).toBe("com.example.dnscrypt-proxy");
    expect(description.confirmLabel).toBe("Stop service and continue");
    expect(description.facts).toContainEqual({
      label: "Service name",
      value: "com.example.dnscrypt-proxy",
    });
    expect(description.willHappen).toContain("temporarily stop the macOS service");
    expect(description.windowsDiscovery).toContain("macOS system DNS");
    expect(description.windowsDiscovery).not.toContain("Windows");
    expect(description.afterDisconnect).toContain("restarts");
    expect(description.isMicrosoft).toBe(false);
  });

  it("describes a macOS application holding port 53", () => {
    const macFinding: RecoveryFinding = {
      ...finding({
        transport: "udp",
        address: "127.0.0.1:53",
        pid: 501,
        process_name: "SimpleDns",
        app_label: "Simple DNS",
      }),
      scenario: "macos-port53-conflict",
    };
    const description = describeRecoveryFinding(macFinding, "macos");
    expect(description.title).toBe("An application is using the DNS port");
    expect(description.confirmLabel).toBe("Close app and continue");
    expect(description.windowsDiscovery).toContain("macOS system DNS");
    expect(description.windowsDiscovery).not.toContain("Windows");
    expect(description.afterDisconnect).toContain("will not be reopened automatically");
  });

  it("falls back to a clear repair confirmation for other recovery findings", () => {
    const description = describeRecoveryFinding({
      scenario: "helper-unavailable",
      severity: "error",
      evidence: "The privileged helper is not installed or configured.",
      risk: "needs_confirmation",
      action: "install-helper",
      confirmation_token: "token-2",
    });
    expect(description.title).toBe("Allow Auto Recovery to continue?");
    expect(description.confirmLabel).toBe("Apply repair and continue");
    expect(description.summary).toContain("privileged helper");
  });
});

describe("recovery confirmation dialog", () => {
  it("renders owner facts, impact disclosure and confirm/cancel actions", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <RecoveryConfirmDialog
          finding={finding({
            transport: "tcp",
            address: "127.0.0.1:53",
            pid: 4676,
            process_name: "dnscrypt-proxy.exe",
            service_name: "dnscrypt-proxy",
            app_label: "DNSCrypt proxy",
          })}
          busy={false}
          error=""
          onCancel={() => undefined}
          onConfirm={() => undefined}
        />
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain("A service is using the DNS port");
    expect(html).toContain("Windows service");
    expect(html).toContain("DNSCrypt proxy");
    expect(html).toContain("Service name");
    expect(html).toContain("dnscrypt-proxy");
    expect(html).toContain("PID 4676");
    expect(html).toContain("Windows network discovery");
    expect(html).toContain("After you disconnect");
    expect(html).toContain("Cancel");
    expect(html).toContain("Stop service and continue");
  });

  it("renders macOS discovery wording when the report platform is macOS", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <RecoveryConfirmDialog
          finding={{
            ...finding({
              transport: "udp",
              address: "127.0.0.1:53",
              pid: 501,
              process_name: "SimpleDns",
              app_label: "Simple DNS",
            }),
            scenario: "macos-port53-conflict",
          }}
          platform="macos"
          busy={false}
          error=""
          onCancel={() => undefined}
          onConfirm={() => undefined}
        />
      </DesktopLayoutProvider>,
    );
    expect(html).toContain("macOS network discovery");
    expect(html).not.toContain("Windows network discovery");
    expect(html).toContain("Close app and continue");
  });

  it("keeps the dialog open with an error banner when confirmation fails", () => {
    const html = renderToStaticMarkup(
      <DesktopLayoutProvider>
        <RecoveryConfirmDialog
          finding={finding({
            transport: "udp",
            address: "127.0.0.1:53",
            pid: 501,
            process_name: "SimpleDns",
          })}
          busy={false}
          error="Ordonnanz could not stop SimpleDns."
          onCancel={() => undefined}
          onConfirm={() => undefined}
        />
      </DesktopLayoutProvider>,
    );
    expect(html).toContain('role="alert"');
    expect(html).toContain("Ordonnanz could not stop SimpleDns.");
  });
});
