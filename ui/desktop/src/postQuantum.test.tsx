import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { PostQuantumStatus } from "./bridge/types";
import { I18nProvider } from "./i18n";
import {
  isSecurityTipVisible, outboundLacksHybrid, PostQuantumConnection,
  profileLacksHybrid, SECURITY_TIPS, SecurityTipNote,
} from "./postQuantum";

describe("post-quantum connection evidence and guidance", () => {
  const status: PostQuantumStatus = {
    key_exchange: "hybrid",
    authentication: "classical",
    protocol: "vless",
    downgraded: false,
    policy: "require",
  };

  it("reports hybrid exchange separately from classical authentication", () => {
    const html = renderToStaticMarkup(<I18nProvider><PostQuantumConnection status={status} /></I18nProvider>);
    expect(html).toContain("Hybrid verified");
    expect(html).toContain("Peer authentication");
    expect(html).toContain("Classical");
    expect(html).not.toContain("classical key exchange after");
    expect(html).not.toContain("show this again");
  });

  it("renders unknown and the observed fallback without making a hybrid claim", () => {
    const unknown = renderToStaticMarkup(<I18nProvider><PostQuantumConnection /></I18nProvider>);
    expect(unknown).toContain("Unverified");
    expect(unknown).not.toContain("Hybrid verified");
    const fallback = renderToStaticMarkup(<I18nProvider><PostQuantumConnection status={{
      ...status, key_exchange: "classical", downgraded: true, policy: "warn",
    }} /></I18nProvider>);
    expect(fallback).toContain("peer selected classical key exchange");
    expect(fallback).not.toContain("Hybrid verified");
  });

  it("renders only the visible section guides and keeps the controls accessible in RTL", () => {
    const render = (dismissed_tips: string[], post_quantum_policy: "warn" | "require" = "warn") => renderToStaticMarkup(
      <I18nProvider initialLanguage="en" initialDirection="rtl">
        {SECURITY_TIPS.map((tip) => <SecurityTipNote key={tip.id} tip={tip}
          visible={isSecurityTipVisible({ dismissed_tips, post_quantum_policy }, tip.id)}
          onDismiss={() => {}} />)}
      </I18nProvider>,
    );
    const one = render([SECURITY_TIPS[0].id, "future.tip"]);
    expect(one).toContain('dir="rtl"');
    expect(one).not.toContain('role="note" aria-label="Connection"');
    expect(one).toContain('role="note" aria-label="Profile editor"');
    expect(one).toContain('role="note" aria-label="Outbound editor"');
    expect(one).toContain("show this again");
    const restored = render([SECURITY_TIPS[1].id]);
    expect(restored).toContain('role="note" aria-label="Connection"');
    expect(restored).not.toContain('role="note" aria-label="Profile editor"');
    expect(render([], "require")).not.toContain('role="note"');
    expect(isSecurityTipVisible({ dismissed_tips: [SECURITY_TIPS[0].id], post_quantum_policy: "warn" }, "future.tip")).toBe(true);
  });

  it("flags configured unsupported paths without treating unreferenced outbounds as active", () => {
    const vless = { type: "vless", tag: "encrypted", tls: { reality: {} } };
    const vmess = { type: "vmess", tag: "legacy" };
    expect(outboundLacksHybrid(vmess)).toBe(true);
    expect(outboundLacksHybrid(vless)).toBe(false);
    expect(profileLacksHybrid({ route: { final: "encrypted" }, outbounds: [vless, vmess] })).toBe(false);
    expect(profileLacksHybrid({
      route: { final: "encrypted", rules: [{ outbound: "legacy" }] },
      outbounds: [vless, vmess],
    })).toBe(true);
    expect(profileLacksHybrid({
      route: { final_balancer: "pool", balancers: [{ tag: "pool", selector: ["leg"] }] },
      outbounds: [vless, vmess],
    })).toBe(true);
  });
});
