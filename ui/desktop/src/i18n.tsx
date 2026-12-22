import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type Locale = "en" | "fa";
export type Direction = "ltr" | "rtl";
export type DirectionPreference = "auto" | Direction;

const RTL_LOCALES: readonly Locale[] = ["fa"];

const EN: Record<string, string> = {
  "app.desktopClient": "Desktop client",
  "app.ordonnanz": "ordonnanz",
  "nav.connection": "Connection",
  "nav.profiles": "Profiles",
  "nav.profileEditor": "Profile editor",
  "nav.subscriptions": "Subscriptions",
  "nav.logs": "Logs & events",
  "nav.gaming": "Optimizer",
  "nav.connections": "Connections",
  "nav.testing": "Connection tests",
  "nav.routing": "Routing",
  "nav.routeTester": "Route trace",
  "nav.dns": "DNS",
  "routing.policyTab": "Routing",
  "nav.core": "Core",
  "nav.settings": "Settings",
  "nav.onboarding": "Permissions",
  "nav.diagnostics": "Diagnostics",
  "common.refresh": "Refresh",
  "common.connect": "Connect",
  "common.disconnect": "Disconnect",
  "common.cancel": "Cancel",
  "common.save": "Save",
  "common.delete": "Delete",
  "common.add": "Add",
  "common.close": "Close",
  "common.import": "Import",
  "common.export": "Export",
  "common.apply": "Apply",
  "common.reset": "Reset",
  "common.loading": "Loading",
  "common.empty": "Nothing here yet",
  "common.error": "Something went wrong",
  "common.retry": "Retry",
  "balancers.title": "Balancer health",
  "balancers.description": "Health and latency come from probes sent through each outbound.",
  "balancers.loading": "Reading balancer health…",
  "balancers.unavailable": "Could not read balancer health from the core.",
  "balancers.idle": "Connect a profile with an outbound group to see its health.",
  "balancers.empty": "The active profile has no outbound groups.",
  "balancers.backup": "Configured backup",
  "balancers.last_member": "Last selected outbound",
  "balancers.last_fallback": "Backup selected",
  "balancers.last_unavailable": "Last connection had no eligible outbound.",
  "balancers.no_selection": "This group has yet to handle a connection.",
  "balancers.outbound": "Outbound",
  "balancers.health": "Health",
  "balancers.latency": "Latency",
  "balancers.ms": "{value} ms",
  "balancers.unmonitored": "Probes off",
  "balancers.pending": "Waiting for probe",
  "balancers.stale": "Result expired",
  "balancers.healthy": "Healthy",
  "balancers.unreachable": "Unreachable",
  "balancers.random": "Random",
  "balancers.round_robin": "Round robin",
  "balancers.least_ping": "Lowest latency",
  "balancers.least_load": "Most stable",
  "balancers.failover": "Failover",
  "connection.title": "Connection",
  "connection.idle": "Ready to connect",
  "connection.active": "Connected",
  "connection.starting": "Connecting…",
  "connection.error": "Connection failed",
  "connection.profile": "Active profile",
  "connection.mode": "Connection mode",
  "profiles.title": "Profiles",
  "profiles.groups": "Groups",
  "profiles.import": "Import profile",
  "profiles.export": "Export profile",
  "settings.title": "Settings",
  "pq.title": "Post-quantum security",
  "pq.policy": "Post-quantum key exchange",
  "pq.policyHint": "Warn keeps existing peers usable. Require blocks managed connections until hybrid key exchange succeeds. Reconnect to apply a policy change.",
  "pq.warn": "Warn",
  "pq.require": "Require",
  "pq.inherit": "Use Settings policy",
  "pq.profileHint": "This profile can require hybrid exchange. A Require policy in Settings also applies to this profile.",
  "pq.keyExchange": "Key exchange",
  "pq.authentication": "Peer authentication",
  "pq.hybrid": "Hybrid verified",
  "pq.postQuantum": "Post-quantum verified",
  "pq.classical": "Classical",
  "pq.symmetric": "Shared key",
  "pq.none": "None",
  "pq.unknown": "Unverified",
  "pq.fallback": "The peer selected classical key exchange after this app offered a hybrid option.",
  "pq.connectionTip": "This connection uses a non-hybrid path. Ask your provider for a profile with hybrid key exchange if you need that protection.",
  "pq.profileTip": "A managed outbound in this profile lacks hybrid key exchange. Require will refuse that path.",
  "pq.outboundTip": "This outbound lacks hybrid key exchange. Choose a hybrid-capable outbound if you need to use Require.",
  "pq.dismiss": "Don't show this again",
  "pq.restoreTip": "Show this tip again",
  "pq.saveError": "The security tip preference could not be saved.",
  "pq.connectionSection": "Connection",
  "pq.profileSection": "Profile editor",
  "pq.outboundSection": "Outbound editor",
  "settings.appearance": "Appearance",
  "settings.language": "Language",
  "settings.windowTray": "Window and tray",
  "settings.windowCore": "Window, tray and core",
  "settings.connection": "Connection",
  "settings.subscriptions": "Subscriptions",
  "settings.logging": "Logging",
  "settings.integrations": "Integrations",
  "settings.backup": "Backup & restore",
  "settings.themePack": "Theme pack",
  "settings.appearanceMode": "Appearance",
  "settings.accent": "Accent",
  "settings.density": "Density",
  "settings.motion": "Motion",
  "settings.transparency": "Translucent surfaces",
  "settings.fontSize": "Font size",
  "settings.fontFamily": "Font family",
  "settings.direction": "Layout direction",
  "settings.ltr": "Left to right",
  "settings.rtl": "Right to left",
  "settings.auto": "Automatic",
  "settings.linuxDesktop": "Linux desktop",
  "settings.linuxNetworkManagerCompat": "NetworkManager connectivity indicator workaround",
  "settings.linuxNetworkManagerCompatHint": "Optional alternative for GNOME/KDE. When enabled, ordonnanz temporarily pauses NetworkManager's physical-interface connectivity check while a TUN connection is active and restores the previous setting on disconnect. Linux normally works without this; turn it on only if the desktop shows a question-mark or limited-connectivity icon while connected. Takes effect on the next connection.",
  "settings.linuxNetworkManagerCompatNote": "No probe traffic is allowed outside the tunnel; firewall and DNS leak protection stay unchanged.",
  "status.idle": "idle",
  "status.active": "active",
  "status.error": "error",
  "status.cancelled": "cancelled",
  "status.unknown": "unknown",
  "permissions.linux.title": "Linux distribution setup",
  "permissions.linux.description": "Live readiness for the privileged helper, network tools, resolver, service manager and desktop proxy on Linux.",
  "permissions.linux.cap.tun": "TUN / full-device VPN",
  "permissions.linux.cap.helper": "Helper and authorization",
  "permissions.linux.cap.tools": "Network tools",
  "permissions.linux.cap.init": "Service manager and init system",
  "permissions.linux.cap.dns": "Tunneled DNS",
  "permissions.linux.cap.proxy": "System proxy",
  "permissions.linux.cap.profile": "App-managed profiles",
  "permissions.linux.helperHint": "The helper creates the TUN device, routes, firewall rules and DNS capture. The first connection may show one polkit password prompt; the helper remembers that approval for your user in /var/lib/ordonnanz-helper/authorized-uids so reconnects, app restarts and disconnects do not ask again until an administrator clears that file. DNS uses the helper's capture without extra admin prompts. Systems without polkit accept only a same-user or explicitly started root helper. If the helper is missing, install the distribution package and start the service, then retry.",
  "permissions.linux.systemdHint": "On systemd distributions (Debian/Ubuntu, Fedora, openSUSE, Arch) the daemon runs as a user service and the helper as a dedicated system service. On Alpine/OpenRC both are supervised as dedicated users and the helper uses file capabilities; Alpine ships CLI, daemon, helper, server and MCP only, without the desktop GUI.",
  "permissions.linux.proxyHint": "System-proxy mode works only in a runtime-detected GNOME (gsettings) or KDE Plasma (kioslaverc) session. On XFCE, other desktops or headless sessions it stays disabled: use Local proxy only, or set http_proxy/https_proxy/no_proxy manually.",
  "permissions.linux.profileHint": "Linux profiles are managed by ordonnanz and do not appear in GNOME/KDE NetworkManager VPN menus; no NetworkManager plugin is installed.",
  "permissions.linux.autostartHint": "Auto-start and service control stay with systemd/OpenRC; no separate GUI autostart entry is installed.",
};

const FA: Record<string, string> = {
  "app.desktopClient": "کلاینت دسکتاپ",
  "app.ordonnanz": "ordonnanz",
  "nav.connection": "اتصال",
  "nav.profiles": "پروفایل‌ها",
  "nav.profileEditor": "ویرایشگر پروفایل",
  "nav.subscriptions": "اشتراک‌ها",
  "nav.logs": "گزارش‌ها و رویدادها",
  "nav.gaming": "بازی‌ها",
  "nav.connections": "اتصال‌های فعال",
  "nav.testing": "آزمون‌های اتصال",
  "nav.routing": "مسیریابی",
  "nav.routeTester": "ردیابی مسیر",
  "nav.dns": "DNS",
  "routing.policyTab": "مسیریابی",
  "nav.core": "هسته",
  "nav.settings": "تنظیمات",
  "nav.onboarding": "دسترسی‌ها",
  "nav.diagnostics": "عیب‌یابی",
  "common.refresh": "تازه‌سازی",
  "common.connect": "اتصال",
  "common.disconnect": "قطع اتصال",
  "common.cancel": "لغو",
  "common.save": "ذخیره",
  "common.delete": "حذف",
  "common.add": "افزودن",
  "common.close": "بستن",
  "common.import": "ورود",
  "common.export": "خروجی",
  "common.apply": "اعمال",
  "common.reset": "بازنشانی",
  "common.loading": "در حال بارگذاری",
  "common.empty": "هنوز چیزی نیست",
  "common.error": "خطایی رخ داد",
  "common.retry": "تلاش دوباره",
  "balancers.title": "سلامت گروه‌های خروجی",
  "balancers.description": "سلامت و تأخیر با آزمونی که از همان خروجی عبور می‌کند اندازه‌گیری می‌شوند.",
  "balancers.loading": "در حال خواندن وضعیت سلامت…",
  "balancers.unavailable": "خواندن وضعیت سلامت از هسته ممکن نشد.",
  "balancers.idle": "برای دیدن وضعیت سلامت، یک پروفایل دارای گروه خروجی را وصل کنید.",
  "balancers.empty": "پروفایل فعال گروه خروجی ندارد.",
  "balancers.backup": "خروجی پشتیبان",
  "balancers.last_member": "آخرین خروجی انتخاب‌شده",
  "balancers.last_fallback": "مسیر پشتیبان انتخاب شد",
  "balancers.last_unavailable": "برای آخرین اتصال هیچ خروجی واجد شرایطی نبود.",
  "balancers.no_selection": "این گروه هنوز اتصالی را مسیریابی نکرده است.",
  "balancers.outbound": "خروجی",
  "balancers.health": "سلامت",
  "balancers.latency": "تأخیر",
  "balancers.ms": "{value} میلی‌ثانیه",
  "balancers.unmonitored": "پایش خاموش",
  "balancers.pending": "منتظر نتیجهٔ آزمون",
  "balancers.stale": "نتیجه منقضی شده",
  "balancers.healthy": "سالم",
  "balancers.unreachable": "خارج از دسترس",
  "balancers.random": "تصادفی",
  "balancers.round_robin": "چرخشی",
  "balancers.least_ping": "کمترین تأخیر",
  "balancers.least_load": "بیشترین پایداری",
  "balancers.failover": "جایگزینی هنگام خرابی",
  "connection.title": "اتصال",
  "connection.idle": "آماده اتصال",
  "connection.active": "متصل",
  "connection.starting": "در حال اتصال…",
  "connection.error": "اتصال ناموفق بود",
  "connection.profile": "پروفایل فعال",
  "connection.mode": "حالت اتصال",
  "profiles.title": "پروفایل‌ها",
  "profiles.groups": "گروه‌ها",
  "profiles.import": "ورود پروفایل",
  "profiles.export": "خروجی پروفایل",
  "settings.title": "تنظیمات",
  "pq.title": "امنیت پساکوانتومی",
  "pq.policy": "تبادل کلید پساکوانتومی",
  "pq.policyHint": "حالت هشدار اتصال به همتاهای فعلی را حفظ می‌کند. حالت الزامی تا تأیید تبادل کلید ترکیبی، اتصال‌های مدیریت‌شده را مسدود می‌کند. برای اعمال تغییر، دوباره متصل شوید.",
  "pq.warn": "هشدار",
  "pq.require": "الزامی",
  "pq.inherit": "استفاده از سیاست تنظیمات",
  "pq.profileHint": "این پروفایل می‌تواند تبادل کلید ترکیبی را الزامی کند. سیاست الزامی در تنظیمات برای این پروفایل هم اعمال می‌شود.",
  "pq.keyExchange": "تبادل کلید",
  "pq.authentication": "احراز هویت همتا",
  "pq.hybrid": "ترکیبی تأیید شد",
  "pq.postQuantum": "پساکوانتومی تأیید شد",
  "pq.classical": "کلاسیک",
  "pq.symmetric": "کلید مشترک",
  "pq.none": "بدون حفاظت",
  "pq.unknown": "تأییدنشده",
  "pq.fallback": "همتا پس از پیشنهاد تبادل کلید ترکیبی، تبادل کلید کلاسیک را انتخاب کرد.",
  "pq.connectionTip": "این اتصال از مسیر غیرترکیبی استفاده می‌کند. اگر به این حفاظت نیاز دارید، از ارائه‌دهنده پروفایلی با تبادل کلید ترکیبی بخواهید.",
  "pq.profileTip": "یکی از خروجی‌های مدیریت‌شدهٔ این پروفایل تبادل کلید ترکیبی ندارد. حالت الزامی این مسیر را رد می‌کند.",
  "pq.outboundTip": "این خروجی تبادل کلید ترکیبی ندارد. برای استفاده از حالت الزامی، خروجی سازگار با تبادل کلید ترکیبی انتخاب کنید.",
  "pq.dismiss": "دیگر نشان نده",
  "pq.restoreTip": "این راهنما را دوباره نشان بده",
  "pq.saveError": "ذخیرهٔ ترجیح نمایش راهنمای امنیتی ممکن نشد.",
  "pq.connectionSection": "اتصال",
  "pq.profileSection": "ویرایشگر پروفایل",
  "pq.outboundSection": "ویرایشگر خروجی",
  "settings.appearance": "ظاهر",
  "settings.language": "زبان",
  "settings.windowTray": "پنجره و سینی",
  "settings.windowCore": "پنجره، سینی و هسته",
  "settings.connection": "اتصال",
  "settings.subscriptions": "اشتراک‌ها",
  "settings.logging": "گزارش‌گیری",
  "settings.integrations": "یکپارچه‌سازی‌ها",
  "settings.backup": "پشتیبان‌گیری و بازیابی",
  "settings.themePack": "بسته پوسته",
  "settings.appearanceMode": "حالت نمایش",
  "settings.accent": "رنگ تأکید",
  "settings.density": "چگالی",
  "settings.motion": "حرکت",
  "settings.transparency": "سطوح نیمه‌شفاف",
  "settings.fontSize": "اندازه قلم",
  "settings.fontFamily": "خانواده قلم",
  "settings.direction": "جهت چیدمان",
  "settings.ltr": "چپ به راست",
  "settings.rtl": "راست به چپ",
  "settings.auto": "خودکار",
  "settings.linuxDesktop": "میزکار لینوکس",
  "settings.linuxNetworkManagerCompat": "راه‌حل جایگزین نشانگر اتصال NetworkManager",
  "settings.linuxNetworkManagerCompatHint": "راه‌حل اختیاری برای GNOME/KDE. با فعال‌کردن آن، ordonnanz بررسی اتصال NetworkManager روی رابط فیزیکی را هنگام فعال‌بودن اتصال TUN به‌طور موقت متوقف می‌کند و تنظیم قبلی را هنگام قطع اتصال برمی‌گرداند. لینوکس معمولاً بدون این گزینه درست کار می‌کند؛ فقط اگر دسکتاپ هنگام اتصال نشانگر علامت سؤال یا اتصال محدود نشان داد آن را فعال کنید. اعمال آن از اتصال بعدی شروع می‌شود.",
  "settings.linuxNetworkManagerCompatNote": "هیچ ترافیک آزمایشی خارج از تونل مجاز نمی‌شود؛ فایروال و محافظت در برابر نشت DNS بدون تغییر می‌مانند.",
  "status.idle": "آماده",
  "status.active": "فعال",
  "status.error": "خطا",
  "status.cancelled": "لغوشده",
  "status.unknown": "نامشخص",
  "permissions.linux.title": "راه‌اندازی توزیع لینوکس",
  "permissions.linux.description": "وضعیت زنده راهبر ممتاز، ابزارهای شبکه، DNS، مدیر سرویس و پراکسی دسکتاپ روی لینوکس.",
  "permissions.linux.cap.tun": "TUN / تونل کل دستگاه",
  "permissions.linux.cap.helper": "راهبر و احراز هویت",
  "permissions.linux.cap.tools": "ابزارهای شبکه",
  "permissions.linux.cap.init": "مدیر سرویس و سیستم آغاز",
  "permissions.linux.cap.dns": "DNS از تونل",
  "permissions.linux.cap.proxy": "پراکسی سیستم",
  "permissions.linux.cap.profile": "پروفایل‌های برنامه",
  "permissions.linux.helperHint": "راهبر دستگاه TUN، مسیرها، فایروال و توقیف DNS را می‌سازد. اتصال اول ممکن است یک پنجره رمز polkit را نشان دهد؛ راهبر این تأیید را برای کاربر شما در /var/lib/ordonnanz-helper/authorized-uids به خاطر می‌سپارد، بنابراین اتصال دوباره، بستن و باز کردن برنامه و قطع اتصال دیگر رمز نمی‌خواهد تا زمانی که مدیر آن فایل را پاک کند. DNS از توقیف راهبر استفاده می‌کند و رمز مدیریتی اضافه نمی‌خواهد. در سیستم‌های بدون polkit فقط راهبری که با همان کاربر یا صریحاً با root اجرا شده باشد پذیرفته می‌شود. اگر راهبر موجود نیست، بسته توزیع را نصب و سرویس را اجرا کنید و سپس دوباره تلاش کنید.",
  "permissions.linux.systemdHint": "در توزیع‌های systemd (دبیان/اوبونتو، فدورا، openSUSE، آرچ) دیمن به‌صورت سرویس کاربر و راهبر به‌صورت سرویس سیستمی اختصاصی اجرا می‌شود. در آلپاین/OpenRC هر دو به‌صورت کاربران اختصاصی مدیریت می‌شوند و راهبر از توانمندی فایل استفاده می‌کند؛ آلپاین فقط CLI، دیمن، راهبر، سرور و MCP را دارد و رابط گرافیکی دسکتاپ ندارد.",
  "permissions.linux.proxyHint": "حالت پراکسی سیستم فقط در نشست شناسایی‌شده GNOME (gsettings) یا KDE Plasma (kioslaverc) کار می‌کند. در XFCE، دسکتاپ‌های دیگر یا نشست بدون نمایشگر غیرفعال است: از «فقط پراکسی محلی» یا متغیرهای http_proxy/https_proxy/no_proxy به‌صورت دستی استفاده کنید.",
  "permissions.linux.profileHint": "پروفایل‌های لینوکس توسط ordonnanz مدیریت می‌شوند و در منوی VPN برنامه NetworkManager در GNOME/KDE دیده نمی‌شوند؛ افزونه NetworkManager نصب نمی‌شود.",
  "permissions.linux.autostartHint": "اجرای خودکار و کنترل سرویس در اختیار systemd/OpenRC است؛ هیچ ورودی اجرای خودکار گرافیکی جدا نصب نمی‌شود.",
};

export const MESSAGES: Record<Locale, Record<string, string>> = { en: EN, fa: FA };

export const resolveDirection = (
  language: Locale,
  preference: DirectionPreference = "auto",
): Direction =>
  preference === "auto" ? (RTL_LOCALES.includes(language) ? "rtl" : "ltr") : preference;

export type Translate = (
  key: string,
  values?: Record<string, string | number>,
) => string;

export const createTranslator =
  (language: Locale) =>
  (key: string, values?: Record<string, string | number>): string => {
    let text = MESSAGES[language][key] ?? MESSAGES.en[key] ?? key;
    if (values) {
      for (const [name, value] of Object.entries(values)) {
        text = text.replaceAll(`{${name}}`, String(value));
      }
    }
    return text;
  };

export const formatNumber = (value: number, language: Locale): string =>
  new Intl.NumberFormat(language === "fa" ? "fa-IR" : "en-US").format(value);

export const formatBytes = (bytes: number, language: Locale): string => {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const formatted = new Intl.NumberFormat(language === "fa" ? "fa-IR" : "en-US", {
    maximumFractionDigits: unit === 0 ? 0 : 1,
  }).format(value);
  return `${formatted} ${units[unit]}`;
};

export const formatDuration = (seconds: number, language: Locale): string => {
  const safe = Number.isFinite(seconds) ? Math.max(0, Math.floor(seconds)) : 0;
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  const formatter = new Intl.NumberFormat(language === "fa" ? "fa-IR" : "en-US");
  if (hours > 0) {
    return `${formatter.format(hours)}h ${formatter.format(minutes)}m`;
  }
  if (minutes > 0) {
    return `${formatter.format(minutes)}m ${formatter.format(secs)}s`;
  }
  return `${formatter.format(secs)}s`;
};

export interface I18nContextValue {
  language: Locale;
  direction: Direction;
  directionPreference: DirectionPreference;
  t: Translate;
  setLanguage: (language: Locale) => void;
  setDirectionPreference: (preference: DirectionPreference) => void;
  formatNumber: (value: number) => string;
  formatBytes: (bytes: number) => string;
  formatDuration: (seconds: number) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export interface I18nProviderProps {
  children: ReactNode;
  initialLanguage?: Locale;
  initialDirection?: DirectionPreference;
}

export const I18nProvider = ({
  children,
  initialLanguage = "en",
  initialDirection = "auto",
}: I18nProviderProps) => {
  const [language, setLanguage] = useState<Locale>(initialLanguage);
  const [directionPreference, setDirectionPreference] =
    useState<DirectionPreference>(initialDirection);
  const direction = resolveDirection(language, directionPreference);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = language;
      document.documentElement.dir = direction;
    }
  }, [language, direction]);

  const value = useMemo<I18nContextValue>(() => {
    const t = createTranslator(language);
    return {
      language,
      direction,
      directionPreference,
      t,
      setLanguage,
      setDirectionPreference,
      formatNumber: (value) => formatNumber(value, language),
      formatBytes: (bytes) => formatBytes(bytes, language),
      formatDuration: (seconds) => formatDuration(seconds, language),
    };
  }, [language, direction, directionPreference]);

  return (
    <I18nContext.Provider value={value}>
      <div className="i18n-root" lang={language} dir={direction}>
        {children}
      </div>
    </I18nContext.Provider>
  );
};

export const useI18n = (): I18nContextValue => {
  const value = useContext(I18nContext);
  if (!value) {
    throw new Error("useI18n must be used inside I18nProvider");
  }
  return value;
};

/** Props for values that must remain LTR (URLs, IPs, ports, code) inside RTL layouts. */
export const ltrValueProps = { dir: "ltr" as const };
