# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Android keeps app startup and shutdown responsive: Compose theme shapes are allocated
  once, the update check starts after the first content is set, and TUN planning/establish,
  native core start/stop/probe/import and TUN attach/detach run on `Dispatchers.IO` with
  synchronized core creation instead of blocking the main thread.

- Windows desktop startup and quit no longer spawn PowerShell, `tasklist.exe` or `taskkill.exe`
  on the hot path: helper service status, core process lookup and termination, and the
  per-user PATH check use native Windows APIs. macOS and Linux desktop startup and quit use
  native process lookup (`proc_pidpath`/`KERN_PROCARGS2` and `/proc`) and POSIX signals
  instead of spawning `ps` and `kill`; macOS surfaces-agent setup runs off the startup path
  without spawning `/usr/bin/id`, and duplicate core enumeration exits early. Auto-reconnect
  preparation also runs off the startup path, so opening and closing the app no longer waits
  on subprocess startup.

- Windows, macOS and Linux now reach private networks and local devices automatically while
  **Route private networks directly** is on: the fail-closed firewall guard permits built-in
  private IPv4/IPv6 ranges without adding OS bypass routes, so on-link LAN traffic such as
  a router panel is no longer dropped while Route trace still reports Direct. On Windows,
  explicit **Windows OS bypass prefixes** remain for other destinations, and the kill switch
  still blocks direct traffic until turned off.

- Android now keeps local devices and private networks directly reachable by default: the
  `VpnService` plan excludes the built-in non-loopback private IPv4/IPv6 ranges from tunnel
  capture, matching the desktop **Route private networks directly** behavior. Android 13+
  uses `VpnService.Builder.excludeRoute`; Android 8–12 installs the equivalent public CIDR
  complement routes so public traffic stays fail-closed inside the tunnel.

- Optimizer adds a **Custom Auto** traffic preset: choose any combination of activity categories
  (Gaming, Communication, Social, AI & Agents, Development, Streaming and Downloads).
  Streaming uses media startup and other chosen categories favor short replies. The selection
  is saved locally, applies live to new and existing TUN flows without changing routes, and
  stays independent of Always prioritize, Custom and per-game priority. The desktop Traffic
  preset selector shows category chips for Custom Auto and the Priority overview reports
  chosen categories.

- Optimizer downloads and media controls: the TUN scheduler recognizes known download hosts
  such as `steamcontent.com`, `steampipe.akamaized.net` and Epic download hosts as bulk
  downloads rather than ordinary requests or playback. Saved direct service domains now apply
  on TCP 80 and 443 by host name even when the DNS scheduling hint is older or shared, so a
  single `steamcontent.com` subdomain rule covers Steam downloads. Recognized downloads get a
  bounded larger per-flow ring, a deeper upload queue, 16 KiB bulk reads and extra shared
  queue borrowing while game, call and media-start turns stay protected. Streaming and
  Downloads app groups stay in place; a separate **Other** section prioritizes detected
  traffic types (Downloads, Video streaming and Media) with saved switches, and **Prioritize
  downloads above apps** gives detected downloads first turns independently of Always
  prioritize while games, calls and apps keep bounded turns. Optimizer adds AnyDesk detection
  and artwork, recognizes THE FINALS `Discovery-d.exe` and `Discovery-e.exe` alongside
  `Discovery.exe` on Windows including when the executable path is hidden, and adds persisted
  custom apps with
  Direct, VPN, Configured routing and Discover destinations modes. Observed per-app hosts and
  IPs can become per-destination direct or VPN rules for that executable. The desktop UI,
  guide and generated catalogue artwork are updated.

- Emergency recovery now opens a dedicated progress dialog that shows plain-language status
  and current activity to Basic users, detailed recovery logs to Advanced users, and keeps
  any required owner/app/service confirmation inside the same dialog. When recovery finishes
  successfully or is cancelled the dialog closes automatically and notifies you that the
  recovery logs were recorded in Logs & events; Emergency recovery start/finish/failure
  events are also written to the daemon log and event history.

- Desktop bridge calls now start or reattach the app-managed core when the daemon control
  endpoint is unavailable and surface the real managed-core startup failure instead of the
  generic `EUNAVAILABLE` hint; desktop Connect requests now opt into Auto Recovery with a
  unique per-connect recovery chain.

- Auto Recovery now asks for confirmation before closing an application or stopping a
  service that holds the loopback DNS port 53 on Windows and macOS. The shared confirmation
  dialog names the application or exact service (including Microsoft service display
  names), shows its process/PID/port, explains the impact on platform network discovery
  (SSDP Discovery, Function Discovery, UPnP and ICS on Windows; Bonjour on macOS) and
  continues the connection after the confirmed repair. Stopped Windows and launchd services
  are restored after disconnect or Emergency recovery, closed apps are not reopened, and
  the helper reports friendly app/service labels. Emergency recovery now reconnects the
  same profile or Optimizer mode and retries Auto Recovery, so its confirmation dialog can
  complete the repair; Linux equivalents cover stale helper/firewall/resolver/proxy state
  and stopped-service restoration after disconnect. The Settings hint and
  desktop/troubleshooting documentation explain the flow.

- Windows Emergency recovery now accepts the helper's `Reconciled` response as success
  instead of reporting a false cleanup failure. Windows startup and teardown batch route
  and permit PowerShell scripts, reuse one physical-interface lookup for DNS capture, move
  the old tunnel teardown off the reconnect health worker, and avoid a blocking PowerShell
  route query before reconnect attempts; Auto Recovery also repairs failed automatic
  reconnect attempts before counting them, and reconnecting after a network change shows
  progress promptly while applying the repaired connection.

- Action menus no longer reopen when their trigger is clicked again while the previous
  menu is still fading out; the trigger now toggles against the mounted popup so a closing
  menu completes its exit.

- Routing Core no longer reserves an empty gap above its panels when there is no
  routing or draft error; the feedback live region stays mounted for announcements but is
  hidden while empty in both layouts.

- The sidebar now shows a compact connection quick-access panel directly below
  **Import profile** on every screen except **Connection**, including expanded desktop and
  mobile/tablet drawers. It reports honest status (disconnected, unknown, unavailable,
  connecting, disconnecting, reconnecting, error and connected), the active profile when
  known, real session rates or totals while connected, and a guarded **Connect** or
  **Disconnect** action (including the system-proxy disconnect confirmation). Profile
  selection, mode capabilities, native setup, lifecycle state and busy guards are checked
  before connecting; unavailable, unknown or held-switch states fall back to explicit
  **Open Connection** navigation instead of attempting an unsafe toggle. The collapsed
  desktop rail shows one accessible status shortcut that uses the same guarded action
  instead of duplicating the panel. A new **Settings → Appearance → Sidebar connection
  panel** toggle is on by default for existing preferences and persists when disabled. The
  panel reveals upward when leaving Connection and exits inertly when returning or
  disabled, respecting reduced motion, and updates from the existing status poll without
  extra requests or shell rerenders.

- Connection route traffic now uses a bounded visual density: each direction shows
  0–3 packets from its own measured rate band, and overall active connections can only
  cap that count—never create motion on a zero-rate direction. Slower packet loops
  (3.4 / 2.5 / 1.7 s for low / medium / high) keep the diagram calm, mobile widths show
  fewer displayed packets, and shared motion timings are now 150 / 220 / 320 ms with
  matching 275 / 240 ms exit timers. A packet is a visual activity cue, not a literal
  packet or connection count.

- Closing dialogs and the mobile navigation drawer now animate reliably instead of snapping.
  Conditional dialog owners (Profiles actions/import/edit/tests/groups, Connection profile
  import and tests, Connections flow details, subscription settings, Diagnostics/Logs export,
  Optimizer comparison portal, QuitTip, onboarding and deep-link confirmation) keep a bounded
  inert retained tree for the short exit while business state, saves, cancels and callbacks
  complete immediately. The last committed dialog title, body and footer stay visible during
  exit so state resets do not flash changed content; focus returns immediately, rapid
  close/reopen cancels the pending timer, and the backdrop fades only its background color so
  the dialog/sheet exit remains visible. The drawer backdrop stays mounted with an
  opacity/visibility transition and the closed drawer is inert; reduced motion still closes
  immediately.

- Live-preview polish fixes: moving route packets use longhand animation properties so
  download keeps its reverse direction and each packet keeps its distinct stagger delay;
  zero-rate lanes are hidden instead of animating, inactive route legends are hidden, and
  the reconnect pulse appears only for a real reconnect wait (never active or stopping).
  The Compact desktop sidebar rail uses 40 px targets on fine pointers and a thin scrollbar
  so every destination fits at 1280 × 720 while coarse layouts remain 44 px; wide Compact
  discovery tips use a compact two-column layout with all actions retained; and textual
  action-menu triggers show a subtle chevron while row Actions icons stay unchanged.

- All desktop section tabs now use one modern borderless language: **Network Testing**
  (**Connection tests** / **Route trace**), Routing and DNS, Logs, Optimizer, and the Routing
  and Profile editor mode tabs are flat icon-and-label controls with a soft accent underline
  instead of a boxed tray or selected pill. Horizontal tab sets stay content-sized on
  desktop, wrap without hiding destinations or scrolling the page, and keep 44 px touch
  targets on phone and coarse pointers. Core and Settings use borderless grouped vertical
  rails with quiet tonal active rows and the same narrow section selector. Optimizer
  category, preset and library filters plus profile group and service-route filters are
  borderless tonal chips while remaining `role=group` pressed filters, not navigation tabs.
  Shortcuts, `aria-selected`, RTL keyboard direction, kept-panel drafts and editor panel
  semantics are preserved.

- The **Connection** route now shows calm, directional traffic based on the core's real
  session counters: blue **Upload** packets travel from **This device** toward **Internet**
  and gold **Download** packets travel back, with bounded rate bands and mirrored RTL
  direction. Idle routes stay dashed, setup pulses gently without claiming traffic,
  stopping drains, and active zero-traffic stays a steady connected route while rates expire
  after counters stop. Tunnel and direct modes prefer decision-scoped telemetry when present
  and label aggregate totals when attribution is unavailable; proxy-only mode never
  attributes aggregate bytes to proxied apps. App and OS reduced-motion preferences show
  static colored markers instead of moving packets.

- The desktop sidebar now has an accessible collapse/expand button beside the page title.
  The collapsed state is a slim 72 px icon rail with tooltips, accessible names, every
  destination still reachable and no clipped or hidden focusable controls; profile quick
  access returns when expanded. The preference is remembered across navigation and reload,
  does not leak into phone or tablet drawers, restores when returning to desktop width, and
  mirrors its position and icon in RTL. Compact and Detailed layouts keep their own
  navigation grouping.

- Shared motion is calmer and more consistent: dialogs, phone sheets, action menus, help
  popovers, notification previews and the notification dialog fade or slide closed with
  focus restored immediately, page content enters only on a real route change (never on
  telemetry ticks), tabs animate their indicator and panel, and the sidebar grid resizes
  with selective content fade. OS `prefers-reduced-motion` and the app's reduced-motion
  theme preference explicitly disable looping animations while preserving static status,
  and animations pause while the connection route is offscreen or the window is hidden.
  No new polling or dependencies were added.

- Shared desktop switches now keep a separate visual pill track (44–52 × 24–28 px,
  scaling with the font-size preference) inside a larger 48 × 44 px touch target on phone
  and coarse pointers, with a centered RTL-aware thumb and reduced-motion support. The
  **Add subscription** dialog removes its nested form card and aligns its fields cleanly
  at phone widths while preserving the secure off default for local subscription servers.

- Action menus now use the approved outline **Actions** icon (list lines with a small
  down-chevron) instead of vertical dots, with the same token-based expanded and focus
  state for icon and text triggers across row and narrow-header menus. Routing token
  remove controls use the shared **×** outline icon instead of a raw glyph; accessible
  names, menu behavior and shortcuts are unchanged.

- Core navigation now uses the shared grouped vertical section rail with semantic icons,
  neutral selected treatment and a labelled section selector on tablet and phone; all eight
  sections and their 1–8 shortcuts remain available, including shortcut selection through
  the narrow selector. **Priority overview** stays visible in Optimizer even when the
  current core does not report preset data, showing an honest unavailable state without
  writing unsupported presets, and the Overview plus seven activity category filters are
  always restored with disabled labels when legacy category metadata is unavailable.

- Cards, discovery tips, empty states, Optimizer cards and unread notifications now use
  uniform neutral borders or subtle surfaces without decorative colored vertical side
  stripes. Semantic warnings and status distinctions keep their readable labels, icons and
  uniform semantic borders, while ordinary layout dividers and selection indicators stay.
  The rule is documented in the desktop design system and guarded by a layout contract test.

- Desktop layout now follows one documented placement contract across screens and dialogs:
  title and page status lead the header while stable page actions trail; panels, toolbars,
  form fields, tables and dialogs share logical inline alignment, responsive wrapping and
  tabular trailing numeric columns. Phone dialog actions stack with the primary action last,
  tablet and phone headers keep essential status and actions visible without squeezing tabs,
  and RTL mirrors layout while keeping technical values and paths direction-safe. Critical
  warnings remain beside their controls and outside overflow or optional tips.

- First launch now starts with the recommended **Basic** interface and **Compact** layout
  while keeping the system theme and all network, permission, routing and security defaults
  unchanged. Onboarding offers optional Basic/Advanced and Compact/Detailed overrides on the
  Welcome step, keeps previously saved choices for returning users, and ends at Connection or
  a clear profile import when no profile exists. Lightweight contextual discovery tips on
  Connection, Profiles, Optimizer, Network Testing and Settings explain one optional feature
  at a time with **Learn more**, **Not now** (session only) and **Don't show again**
  (persisted). **Settings → Tips** lists optional tips and resets one tip or a page without
  affecting notification dismissal or any critical warning.

- Shared desktop chrome now uses a responsive AppShell header with grouped low-priority
  utilities and an accessible overflow menu on tablet and phone. **Optimizer** sits directly
  above **Settings** in Compact Essentials and Detailed navigation. Settings uses a grouped
  vertical section rail on desktop and a labelled current-section selector on tablet and
  phone; other tabbed screens use shared borderless underline tabs with keyboard navigation.
  Shared action menus add icons, separators, keyboard navigation, same-trigger toggle,
  collision-aware placement and phone sheets. The notifications inbox supports independent
  read/unread, dismiss and confirmed clear actions with an honest empty state. Dialogs use
  scrolling content with stable header/actions, bottom sheets on phones, focus trapping and
  return, and entry motion that honors reduced-motion preferences. Typography, controls,
  cards and touch targets scale from the existing font-size preference with bounded sizing.

- Domains marked direct in Optimizer are saved on the device across reconnects,
  restarts and routing resets, and apply immediately to new matching connections. Routing
  **Reset to default** and **Full reset** read the saved Optimizer direct domains separately
  and add them as direct rules. Removing or changing those rules in Routing Core restores
  them and shows a tip to remove or disable the domain in Optimizer → Service routes to
  return it to normal routing; removing it there also removes its generated routing rule.

- Bypass profiles and routing rules now support `domain_regex` conditions in the shared
  client router and daemon. Bypass Iran's local-network regex rule converts and applies
  instead of failing with `unsupported condition domain_regex`.
- Routing compatibility audit: source-JSON rule-sets support `domain_regex` and reject
  unsupported conditions fail-closed; Xray `geosite.dat` regexp domains compile; Xray
  routing rules import even without balancers with `freedom`/`blackhole` mapped to
  `direct`/`reject`; `ip_is_private: false` no longer broadens a bypass rule; the config
  checker reports invalid `domain_regex` and `ip_cidr` values as `ORD3104`; and sing-box
  route rules that cannot be imported are reported as losses instead of being dropped.
  Added a condition matrix test covering every supported routing matcher, gate and failure
  path.

- Compact Connection now renders the same shared **Live traffic** chart, legend and four real
  metrics as Detailed instead of hiding the plot, with an honest empty state and compact grid
  when disconnected or waiting for samples. Session details stays visible beside the chart in
  both layouts by default and can be collapsed with **Details**; Compact adds an action row for
  testing, profile tests, export and import. Errors, ongoing actions and recovery remain visible
  when warranted, and the circled **!** help affordance now opens contextual help in both layouts
  instead of leaving duplicate inline help markers in Detailed. Detailed uses roomier spacing,
  a taller chart and wider help popovers.
- Desktop workspaces now follow the approved design studies: Routing Core pairs the flow
  preview with a configuration stack and summary row, DNS and Routing System use two-column
  workspaces, Network Testing groups inputs and results with trace details, Core groups
  installation paths and components, Permissions adds a live native VPN status summary,
  Diagnostics pairs support tools with About, Settings separates interface and transparency
  cards, and Optimizer uses clean shared surfaces. Only existing data and controls are shown.

- Desktop layout QA now wraps long page summaries, panel descriptions, field hints, errors
  and empty-state explanations instead of truncating them. Testing jobs use the full width
  when no result panel is open, the DNS pipeline table fits its card at desktop widths, and
  the Connection phase line keeps a stable height across connected and disconnected states.

- Desktop navigation, the Connection dashboard, sidebar profile quick access, details
  inspector and shared dialogs and controls now use one local outline SVG icon set instead
  of mixed Unicode glyphs. Keyboard shortcut labels keep their standard platform modifier
  symbols, and the origami app logo and bundled gaming icons are unchanged.

- The desktop **Connection** page uses a state-driven dashboard with one primary
  **Connect**, **Disconnect** or **Cancel connection** action, selected or active profile
  identity, and a route diagram that reflects tunnel, proxy-only and Optimizer only modes.
  Live traffic rates come from core session byte counters, with duration and measured
  latency where available, and a collapsible, pinnable **Session details** inspector shows
  security, Proxy and Direct usage, lifetime totals, generation and open connections.
  The sidebar adds searchable group-based profile quick access that selects a profile
  without reconnecting. Compact collapses **Tools** and **System** sidebar groups; Detailed
  keeps all groups expanded. Light and dark themes use the shared Ordonnanz tokens.

- Repeated live core updates no longer fall back to disconnecting while connections
  from an earlier generation remain open. After a switch is committed, older workers stay
  alive only for their active flows and the next live handoff can proceed.

- Core updates on an active supported TUN session now try the daemon's live-update
  handoff first: new connections move to the updated core without disconnecting while
  existing flows finish on the previous worker, and the updated version and size are
  reported for the session. When live update is unavailable (for example a new core
  version on disk, a proxy session or an idle connection), the app still disconnects
  safely, replaces the core, and reconnects.

- Successful live core updates now keep their success result styling and notification
  ("Core updated live without disconnecting") instead of reporting a reconnect error.
  After core updates and on a periodic sweep, the desktop host detects and stops
  orphaned Ordonnanz core processes: update workers whose parent core exited and
  duplicate daemon or Windows session-host processes for the same control socket. The
  running managed or external core is protected.

- Failed core updates now show a short recovery checklist for the current operating
  system only: Windows covers quitting and reopening, install-folder security and
  `%LOCALAPPDATA%\ordonnanz` permissions; macOS covers moving the app to Applications,
  restarting the background agent and `~/.local/bin` permissions; Linux covers
  distribution-package updates, the `ordonnanzd` user service and `~/.local/bin`.
  Every checklist points to Connection → Emergency recovery and Diagnostics export when
  the error repeats.

- Core updates now hold a single-instance control endpoint lock and stop duplicate or
  orphaned `ordonnanzd` processes for the same control socket before starting the
  replacement core, so an old and new core cannot remain open together. Reconnect after
  an update is reported only after the new core reaches the active state.

- Local macOS handoffs now include `update-installer.sh`. It verifies the PKG when
  `SHA256SUMS.txt` lists it, clears quarantine, prepares and promotes a Live Update
  handoff when an active supported tunnel and background agent are available, and
  reopens the new app while the connection stays up. Otherwise it closes the old
  desktop and managed core, opens the PKG in Installer, and reopens the updated app
  when Installer closes. `--prepare-only` stops after the checksum and quarantine
  checks.

- Auto Recovery now diagnoses failed desktop connections against a platform-aware
  scenario catalog, applies safe helper-backed repairs, verifies them and retries once
  within strict chain and rolling limits. A default-on **Auto Recovery** switch lives in
  Settings → Window and tray; Connection shows recovery outcomes and Diagnostics shows
  the latest report, pending confirmations and read-only **Run diagnosis** findings.
  Unsigned builds remain normal for TUN/proxy/Optimizer modes; native macOS VPN setup
  guides to the existing user-local signing flow without automatic signing. New
  `/v1/recovery`, preflight, diagnose and confirm endpoints and the combined host/daemon
  recovery bridge state support the feature.

- The desktop app opens in **Compact** layout by default. The sidebar puts
  everyday pages together and opens DNS directly from its own entry. Choose
  **Detailed** under **Settings → Appearance → Desktop layout** to restore the
  original layout. Compact uses flat sections and denser tabs, forms, and
  tables across the desktop. A circled **!** opens optional help in a popover
  beside the relevant control. The full docs open from **Documentation** in the header. Expanded connection tests show
  short preset names, test controls, and results.

- Profiles separates the **Details** and **Columns** buttons from the table.

- Compact **Routing Core** shows recommendation actions in short rows and
  puts explanations in titled help popovers. Select a step in the more compact
  flow preview to inspect its details.

- Compact **DNS** summarizes local and remote paths, puts explanations beside
  their headings and fields, and shows the protocol beside the remote resolver.
  Technical counters and resolver IDs are under **Pipeline details**. **Test DNS**
  uses a full-width sites field with visible IPv4 and IPv6 record choices.

- Desktop switches have separate rows with controls aligned on the right, so
  long labels stay clear of neighboring switches. **Switch state labels** in
  Settings → Appearance lets you show **On** and **Off** to the left or right
  of switches. These labels are hidden by default, including in Add subscription.

- On macOS, **Show in Dock** places its guidance alongside the selector.
  In Compact or a narrow Detailed window, the circled **!** opens the guidance.

- Compact **Window and tray**, **Backup & restore**, and **Onboarding** move
  explanations into help beside the relevant control or heading. Backup shows
  a short warning when an export will include unencrypted secrets.

- Compact **Connection protection** and **macOS widgets & controls** put
  explanations in labeled help. Settings shows **Reset** and **Save** at the
  bottom while there are unsaved changes.

- Compact moves background explanations in Core, Permissions, Monitoring,
  Optimizer, Routing System and Diagnostics into labeled help. Profile and routing
  dialogs put general help beside the dialog title, and Logs & events groups
  update controls separately from actions on log entries.

- Connection, Profiles, Connections and Backup & restore group their actions
  with the picker, list, update status or JSON editor they affect.

- Compact **Connections** puts traffic and routing outcomes above the flow
  list. Select a destination to open the full flow details.

- Optimizer adds **Always prioritize** in Title settings directly above **Include in
  Custom preset**. Supported non-game apps keep short replies or media startup
  priority in every traffic preset, including Custom; Custom remains a separate
  preset. A new **Priority overview** tab and library **Prioritized only** filter
  show which tools and apps take priority for each traffic preset and category.

- macOS TUN no longer drops traffic to non-transport ports on the VPN server address
  while connected. The server permit route already pins that whole address to the
  physical interface, so the PF permit now covers the server address instead of only
  the transport port; a provider panel or other service on the same server stays
  reachable while the tunnel is active.

- The Connection page now notices when the running core or installed core commands
  do not match the core bundled with the app. The update offer shows the old and
  new version and size, safely disconnects an active connection, stops the old core,
  installs the new core, and reconnects the profile; while disconnected it leaves the
  connection off.

- The macOS preparation script now finds Ordonnanz PKGs regardless of version,
  architecture label or signing suffix, clears quarantine from each one it finds,
  and confirms when a PKG is already ready to open.

- Windows installers now bundle executables linked with the static C runtime so helper
  service registration works without a separate Visual C++ Redistributable installation.

- Add **Optimizer only** connection mode on Windows, Linux and macOS: helper TUN
  packet capture routes every flow directly with local DNS optimization and traffic
  priority, without a VPN profile, server, or proxy.

- Windows helper PowerShell commands now time out after 20 seconds. The desktop host
  automatically restarts a managed core whose connection stays in the routes step longer
  than its startup grace (scaled by Windows OS bypass prefixes) and reconnects the profile.

- Windows Optimizer only coalesces direct-egress interface lookups and briefly reuses failed
  lookups, so concurrent connections share one PowerShell query instead of spawning a
  PowerShell process per flow and causing a CPU spike.

- Windows Emergency recovery now reconciles Ordonnanz-owned WFP guard filters, firewall
  rules and outbound defaults, `ordnzt*` routes and adapters, NRPT rules, loopback adapter
  DNS settings and the DNS cache even when the helper recovery journal is missing. The
  helper `repair` command uses the same reconciliation and tolerates residual allow-only WFP
  filters while releasing the blocking guard, including strict-route port 53/853 filters.

- Windows disconnect now confirms the helper's cleanup response instead of silently marking
  the session idle when WFP guard or strict-route filters could not be removed. A failed
  cleanup remains pending/error so Emergency recovery retries the full reconciliation.

- Linux and macOS Emergency recovery now reconcile helper-owned state when invoked:
  Linux removes stale product-owned nftables tables, route table 4242, policy rules,
  resolver snapshots and system-proxy snapshots, while macOS reconciles PF/routes/DNS,
  clears a stale `ordonnanz` PF anchor and matching loopback proxy settings, and flushes
  the DNS cache. Linux helper teardown now reports nftables/route cleanup failures and
  startup clears stale product-owned session artifacts instead of leaving the guard
  table behind.

- Windows TUN selects a physical hardware adapter instead of another VPN client's TUN
  adapter when choosing the uplink for server permits and endpoint DNS. The network map
  classifies Wintun, TAP, WireGuard, OpenVPN and `*-tun` adapters as tunnels and reports
  competing default routes as `tunnel-interface` conflicts.

- Core & app logs now record each startup probe result and failure reason for DNS (LI-4),
  STUN (LI-11) and the TCP echo (LI-13), and the startup failure line lists every
  inconclusive probe reason instead of only the TCP echo reason. Windows startup also logs
  active tunnel adapters, competing default routes and an enabled system proxy before the
  helper changes routing, and logs the bound local DNS resolver address (`127.0.0.1:53` on
  Windows TUN). Windows physical uplink detection keeps a per-family non-virtual fallback
  so normal physical connections and DNS planning still work when no hardware adapter matches.

- Fix Arch package metadata, Windows NSIS payload path resolution, and Linux candidate package validation.

- Desktop release candidates also build a portable Linux AppImage alongside DEB and RPM
  packages, cross-compile Intel macOS on the Apple Silicon runner and reuse prepared
  build caches and one shared desktop frontend build.

- Automatic updates read signed manifests from the download page path
  `https://ordonnanzdev.github.io/download/stable/<target>.json` by default for desktop
  and Android builds, with platform-specific Linux format targets and the existing
  signed-package verification and installer handoff.

- Build and retain native Linux package candidates for Debian, Ubuntu, Fedora, Rocky Linux,
  openSUSE Leap and Tumbleweed, Arch Linux, and Alpine in GitHub Actions.

- Simplified macOS setup on the Download page and added a downloadable preparation script
  for the unsigned PKG. The page also explains how to choose a Linux package.

- Desktop and Android update readers follow validated GitHub release-asset redirects and
  select format-specific Linux manifests.

- The documentation website is available at [ordonnanzdev.github.io](https://ordonnanzdev.github.io/).

- The Rust workspace and apps share one repository. Documentation, the website and
  editor integrations have their own repositories.

### Added

- Desktop DNS now lists public IPv4 and IPv6 presets under Global DNS and shows
  Iranian presets under Local DNS when Bypass Iran is applied. Desktop TUN can
  measure automatic DNS choices on the direct and VPN paths and include regional
  resolvers for the country of the direct connection. An applied country bypass takes
  priority over the detected country. Use **Refresh status** to check the current
  resolver selections without clearing cached answers.

- Optimizer labels original and unofficial artwork on desktop icons.
  Seven community icons replace low-resolution or blurry images. The website
  catalogue shows the same labels and supports searching by icon source.

- Optimizer adds optional GeoSite and GeoIP browser detection lists for 46
  services. IP estimates keep standard priority. All 199 catalog entries
  now have local icons in the desktop app and guide.

- GeoSite now loads domain expressions in binary SRS lists, including
  expression-only lists and broad ad blocking. Routing Core suggests full
  catalog tags so the daemon can fetch the selected files.

- **Optimizer** in the desktop sidebar includes Gaming, seven saved traffic
  presets and 65 additional apps and web services. Telegram, WhatsApp,
  social networks, AI tools and developer apps appear alongside games.
  Existing Gaming shortcuts, service rules and per-game priorities remain available.

- Routing Core adds recommendations beside Bypass lists. Preview GeoSite
  and GeoIP tags, update hosts and torrent destinations. Choose Direct or
  Block rules individually or together for downloads, ads, telemetry,
  phishing and malware addresses before adding them to the draft.

- Gaming separates native **App** connections from estimated **Web** traffic
  and filters live rows by source. Recognized Discord voice domains can
  receive interactive UDP scheduling in browsers without reserving app slots.

- Connections shows routing recommendations at the bottom of the page for
  recognized torrent apps and OS update destinations. Direct suggestions require
  recent two-way traffic to the suggested destination over Direct.

- TUN reserves extra TCP and UDP capacity for identified games and Gaming
  apps under load. Priority games use immediate local TCP acknowledgments.
  New UDP traffic cannot evict active protected associations.

- Gaming recognizes Genshin Impact, Honkai Impact 3rd, Honkai: Star Rail,
  Zenless Zone Zero, Punishing: Gray Raven, Tower of Fantasy, Infinity Nikki
  and Arknights: Endfield. Filter by HoYoverse or Kuro Games in the library.

- The small macOS widget now opens a paged Group list. Picking a group
  shows its valid profiles without changing the connection.

- The macOS widget now has a Refresh button and a countdown to the next
  scheduled check. Active traffic is sampled every second. macOS schedules
  automatic display updates.

- macOS upgrades store one previous application in a ZIP outside Applications.
  Remove it under **Settings → Window and tray → Previous Mac version**.

- On macOS, choose **Settings → Window and tray → Show in Dock** to keep the
  icon visible, hide it with the window, or use the menu bar alone.

### Changed

- Desktop, macOS widgets and native connection notifications use English-only
  copy. The Persian dictionary, language option and Persian notification text
  were removed; explicit layout direction choices remain.

- Optimizer keeps Live connections in one scrollable table with three
  compact rows and fixed headings, even with long VPN exit names, and keeps
  the connections and service-route panels distinct while live traffic refreshes.
  The title overview also shows the TCP connection count beside Connections,
  TCP and UDP totals. The selected title's artwork appears on the left of the
  Title settings heading.

- Gaming checks complete game names behind recognized Wine processes on
  macOS, skips unnecessary parent lookups on Linux and requires an exact
  game folder when identifying the shared Wuthering Waves executable.

- Gaming previews VPN and direct comparisons before sending a test.
  Historical results now explain DNS eligibility and HTTPS failures.

- Gaming shows live connections in a full-width table above service routes.
  Scroll past the first three connections without expanding the page.

- Gaming lists games and applications alphabetically in the dropdown and
  search results, with numbered editions in numeric order.

- Desktop Gaming now uses smaller local WebP icons with higher-resolution
  artwork where available.

- Desktop Gaming shows local icons in search and running cards. Choose
  a title to see its active connections, UDP count and transfer totals
  in an overview that follows the desktop theme and accent.

- Gaming separates Discord invites, gateway, regional voice signaling,
  attachments, media and updates. More titles offer individual service
  domains. The list shows subdomain coverage before approval and keeps
  unobserved hosts visible under **Untested**.

- The Gaming guide now lists games and applications separately with local icons, search IDs and service test hosts.

- Gaming adds 67 desktop games including eight Anno entries. Filter by
  game or application, publisher group, running status and saved preferences.
  Search and sort live connections by protocol, first reply, priority and
  traffic volume. Service routes can show tested, untested or direct entries.

- Gaming recognizes 16 more desktop entries across TEKKEN, Mortal Kombat
  and Civilization. Search by edition and review which website routes
  are shared while keeping game connections and preferences separate.

- Windows Gaming reads running titles through the native process list.
  Background Gaming commands and post-update version checks run without
  opening a console window. Windows still shows administrator prompts.

- Windows setup automatically transfers new connections to a verified transport core. The tunnel session stays open while previous connections finish.

- Private networks and local domain names use Direct by default. The opt-out is included in connection settings backups and survives restores of older backups.

- Bypass Iran supplements its existing rules with Iranian-hosted domains outside `.ir` and refreshes the list automatically while the preset is applied.

- Windows setup now reopens an idle installation after upgrading, preserves active tunnels and shows the desktop shortcut option on a light background.

- The macOS installer uses dark headings on a light background on both the welcome and completion pages.

- Windows setup now guides installation, offers a desktop shortcut and waits
  for the helper service. The macOS package introduces setup and explains
  first launch. Desktop quick setup checks the connection mode before saving.
  The Linux first-install tool detects the package format offline and supports
  downloads from a configured signed feed.

- Ordinary VPN traffic can reuse verified XHTTP connections for independent
  TCP streams across TUN, single-profile and local HTTP/SOCKS proxy modes.
  Reuse respects the server's advertised concurrent stream limit so a busy
  connection can be skipped while a transfer continues.
  Each live update worker has its own cache. Gaming service tests label new
  and reused HTTPS connections and request fresh headers on every test.
  After 20 seconds idle or 30 seconds total, the next test performs a full
  TLS handshake and verifies the service certificate again.

- Gaming lists store, account, online and download routes separately from
  game connections. Each endpoint shows direct and VPN results, including
  errors and local blocks. Users can choose direct independently of speed
  advice and remove each session route separately. Selecting a title now
  filters service results without clearing other titles' comparisons.
  **Add by domain** previews the exact scope before approval, even before
  a service opens or the next desktop TUN session starts.

- Gaming keeps UDP sessions alive during incoming traffic, waits for queued
  service tests and clears timings when the tunnel changes. The temporary
  Windows download filter stops blocking after 10 seconds without a reply
  from a prioritized game.

- Windows desktop TUN updates can use the dedicated Live Update installer
  without terminating the packet owner or restarting the helper. Interactive
  Windows setup can cancel a connection attempt that has not finished, update
  the files and reopen the same profile automatically. It also recovers a failed
  connection after the core confirms cleanup. The LI-13 TCP probe accepts a full
  matching echo as soon as it arrives, even if the server keeps the socket open.
  Local development packages on
  Windows, Linux and macOS can use a verified temporary worker even when the
  version number stays the same. After a canceled update, the temporary
  worker exits when its last connection closes. An expired update can be
  retried without reopening the desktop.

- Gaming shows concurrent game, chat and launcher activity separately.
  Small bidirectional chat datagrams get a bounded turn after game replies.
  Service tests on different titles can run independently.

- Gaming saves region, reported ping and game priority separately per title.
  Search games and regions or enter custom values. HTTPS tests overlap system
  trust loading with connector setup and show the time spent in each stage.

- Ordinary VPN and local proxy connections now compare monitored group
  members using recent latency, variation and probe failures. Priority TUN
  games give more weight to jitter and have extra UDP burst capacity.

- The macOS Network Extension now uses session DNS answers for TUN reply
  scheduling. Desktop tunnels ignore stale and conflicting DNS hints for
  new flows and prefer visible HTTP response types over hostname guesses.

- Advanced tunnel settings now let you order playback, uploads and downloads,
  adjust priority strength and choose how often ordinary replies get a turn.
  Existing settings retain the previous behavior.

- TUN now favors playback, then active uploads and then downloads. It
  reassesses transfer direction as traffic changes, gives upload replies
  earlier turns and preserves regular service for ordinary traffic.

- Routed TUN connections now use the active dialer's cached DNS hints across
  handoffs. Invalid byte ranges and conflicting response lengths no longer
  grant extra HTTP reply priority.

- TUN gives media and downloads temporary priority using plaintext HTTP/1
  response hints, cached DNS labels and transfer patterns. Adaptive TCP
  buffering can use spare queue space earlier within the existing budget.

- TUN adapts streaming buffers and reply priority to uneven arrivals. Core → Connection limits offers fixed thresholds and a shared TCP streaming buffer budget from Off to 16 MiB. Existing settings default to Adaptive and 4 MiB.

- TUN TCP downloads can borrow queue space for short bursts split across small reads.

- TUN waits for space in a full UDP reply queue so brief stalls can recover without dropping replies at that queue.

- TUN gives short replies, recurring streaming bursts and likely video seek requests priority over continuous transfers while reserving turns for bulk traffic.

- TUN uploads combine ready chunks, flush short requests when input pauses and wake the packet loop when upload capacity returns.

- Sustained local proxy uploads and downloads can use 64 KiB reads while space is available. The proxy flushes buffered requests when input pauses.

- The local proxy now uses the saved connection setting as a shared read buffer budget of 8 KiB per unit. Light connections can share capacity and new requests wait for space during bursts.

- Busy TUN downloads can borrow extra queue space. During connection bursts, the tunnel admits additional TCP flows with smaller socket buffers.

- TUN TCP downloads and local proxy transfers adjust read buffers to traffic and release extra space during idle periods. TUN downloads pause when the return queue fills.

- TUN connections forward ready TCP and UDP replies without waiting for the next polling tick.

- Long-running TUN sessions release completed TCP flow summaries after reporting their final counters, limiting memory growth as connections close.

- TCP transfer checks use one small request through the selected profile, with HTTPS by default. UDP checks send three probes and pass on the first matching reply. The displayed rates describe these short samples.

- Profile URL and ping tests report the reason for common TLS failures. Network test timeouts identify the step that ran out of time, such as opening the profile connection or receiving the download body.

- Completed desktop test results can be cleared before rerunning, including individual profiles, DNS checks, route traces, outbound checks, routing validation and Connection tests. Network Testing can clear finished jobs from the current desktop view.

- DNS site and resolver checks, route traces, outbound reachability checks and routing draft validation keep running during desktop navigation and show their results when you return. Connection restores visibility of its latest tests.

- Single and group profile tests run in the background during desktop navigation. The Profiles table shows progress, the latest result and details for each profile.

- Routing System loads the live Windows network map faster by collecting network and software diagnostics in one PowerShell process.

- On Windows and Linux, starting minimized to the tray loads the desktop interface only when you first open it, reducing background memory use.

- Helper-based TUN profile switching now preserves its firewall between profiles. A failed switch keeps the block until retry or Disconnect.

- Clarified subscription switch states, reordered the onboarding actions and simplified the DNS paths and status panels.

### Added

- Desktop Gaming shows running titles, attributed flows, exit decisions,
  service timing and region hints. TUN can prioritize game replies and
  choose a steadier permitted exit using existing burst probes. Windows
  users can temporarily filter new update downloads inside the tunnel.

- **Details** beside **Columns** in Profiles opens a single dialog with the available test results across all groups.

- The desktop sidebar shows an **alpha** badge beside the app name.

- VLESS Vision profiles relay UDP through servers that support XUDP. The desktop editor exposes **UDP forwarding**, including a TCP-only option, and preserves it when importing and exporting VLESS share links. VLESS TLS fingerprint `random` selects a supported browser profile until the core restarts.

- Diagnostics shows the running desktop build alongside the version number.

- The connected URL and ping test on Connection asks which network path to use.

- Settings offers persistent Kill switch protection for helper-based TUN on macOS, Windows and Linux. Windows keeps its WFP guard during disconnect and reconnect. Direct profile tests on Windows use a temporary, socket-scoped WFP permit when protection is off.

- Diagnostics and Logs & Events can preview and save a combined report with selectable logs, events and network details.

- Profile tests ask whether to reach profile servers directly or through the current VPN while connected.

- Connection can switch to another profile while connected and shows the negotiated key exchange and peer authentication side by side.

- Core can remove the managed PATH entry for a single shell without uninstalling the commands.

- On macOS, Routing System can remove an individual scoped IPv6 tunnel default after confirmation and administrator approval.

- Core settings can uninstall the per-user commands, manuals, guide and Ordonnanz PATH entries after confirmation.

- Linux desktop Settings offers an optional TUN kill switch. It blocks direct internet traffic while disconnected or when the VPN is unavailable. Turning the setting off restores normal internet access.

- Desktop Settings can turn automatic recovery of helper-based TUN connections on or off. Reconnect waits through a temporary loss of the server hostname or the network route.

- macOS helper-based TUN reports a startup DNS warning for an unusable answer
  or a suspicious local or reserved address. Site availability is advisory,
  while the transport and tunnel safeguards still determine connection readiness.

- Profiles places **Add subscription** beside **Import profile**. An HTTP or
  HTTPS URL pasted into Import profile can be carried into the subscription form.

- On quit, the desktop can offer to keep the core running and explain how to
  install or expose its standalone commands in Terminal.

- The license guide explains copyright, source availability, warranty and liability limits.

- A desktop setup walkthrough links the download page to profile validation
  and shows how to verify one request in Connections.

- The website now includes a desktop preview and a Download page with
  published GitHub installers, processor guidance and available SHA-256 digests.

- Refreshed all desktop walkthroughs for the new interface and added a
  notification center example. The DNS demo compares local and tunneled
  lookups, and Network Testing shows both connection tests and route traces.

- Desktop installers include the network helper and command-line tools. The
  macOS PKG configures the helper for the local administrator, Linux DEB and
  RPM enable it on first install, and Windows setup registers the service
  under Program Files. The Windows desktop bundle includes the web runtime.

- Routing Core keeps its interactive flow preview and brings rules, outbounds
  and outbound groups into tables with row actions and editing dialogs.
- The Routing Core DNS tab supports custom remote UDP, DoT and DoH resolvers
  and a custom local UDP resolver. Existing DNS links open the new tab.

- Network Testing under Network brings together connection tests and route
  tracing. The former Testing and Route tester links open their corresponding tabs.

- Desktop and CLI report key exchange and peer authentication separately.
  Desktop adds a per-user policy and individually restorable security tips.

- Export one desktop log stream or all three to Downloads as plain text, CSV or
  structured JSON. The export can include every retained entry or apply the current filters.
- Copy an individual log entry or all matching entries in the active tab with
  the desktop copy icon and tooltip.

- DNS audit anchors support v2 with Ed25519 and ML-DSA-65. Both signatures
  and the underlying policy hash chain must verify.

- Native ORDR v2 rule-sets verify both Ed25519 and ML-DSA-65 signatures.
  ORDR v1 remains available through the legacy verifier.

- The daemon warns about outbound paths with no hybrid key exchange and
  refuses those paths before dialing when the profile uses Require.

- VLESS profiles support native 1-RTT ML-KEM-768 and X25519 inner encryption.
  Profile checking, desktop editing and share links preserve the provider setting.

- Trojan inbounds can use configured TLS certificates or REALITY authentication,
  including hybrid key exchange policy and optional ML-DSA-65 transcript signing.

- Desktop client profiles can relay TCP through SOCKS5 and HTTP CONNECT. The
  selected connector is used for routing, DNS over streams and profile tests.
- Desktop Trojan profiles can relay TCP and UDP over verified TLS. An explicit
  `trojan_server_ack` outbound setting selects servers that use a TCP acknowledgement.
- Desktop AnyTLS and Shadowsocks 2022 profiles can relay TCP. AnyTLS share links
  can be imported and exported, and Shadowsocks 2022 validates the configured key.
- Desktop VMess AEAD profiles can relay TCP and UDP using AES-128-GCM or
  ChaCha20-Poly1305 with optional verified TLS.
- Desktop Hysteria 2 and TUIC profiles can relay TCP and UDP over verified
  QUIC. The daemon checks QUIC reachability for those profiles during startup
  and reconnection.

- The transport library can accept TLS 1.3 connections with hybrid key exchange
  and Ed25519, P-256 or ML-DSA-65 certificate credentials.

- Desktop collects action feedback in a notification center with unread counts.
  Windows, Linux and macOS can also show system alerts for network changes,
  VPN interruptions and confirmed reconnections.

- Pinned TLS 1.3 supports ML-DSA-65 server certificate keys and verifies the
  server's ML-DSA-65 CertificateVerify signature.

- VLESS profiles can use ordinary TLS 1.3 with a configured SHA-256 leaf-certificate
  fingerprint, including with hybrid key exchange required by the profile.

- QUIC and daemon HTTPS prefer hybrid X25519MLKEM768 key exchange and support
  optional strict enforcement. HTTPS probes report the negotiated group separately
  from the outer tunnel's handshake.

- Desktop can install verified packages and restart after consent. Managed Linux
  and macOS TUN sessions can hand new flows to temporary and updated workers.
  UDP traffic now bypasses the TCP-only interface to prevent spurious ICMP errors.
- Android checks signed repository releases and downloads the selected APK after consent.

- Windows TUN now uses split-default IPv4 and IPv6 routes instead of one default route,
  supports IPv6 block/tunnel policy, optional validated OS bypass prefixes with a Windows
  Settings warning, physical source-address binding for direct egress, bounded weak-host/
  Mobile Hotspot conflict diagnostics, and default-on strict route WFP blocking for
  non-permitted port 53/853 traffic with a documented DoH/443 limit.

- Server routing groups accept outbound tag prefixes and random selection through the
  routing policy API. Existing exact member lists, round-robin and failover policies
  remain supported.
- The server can probe named outbounds and use recent results for least-ping and
  least-load routing. The control API exposes current group health and latency, with
  aggregate health and routing decision counts in Prometheus metrics.

- Desktop profile editing can combine several saved VLESS profiles into an outbound
  group. The visual routing editor can assign groups to rules or to unmatched traffic.
- Desktop group editing guides users through probe setup, with advanced timing, sampling
  and method controls. Normal and Advanced JSON share one draft, and visual edits
  preserve JSONC comments or ask the user to edit the commented section directly.

- Android can verify a newer Ordonnanz APK selected by the user and hand it to the
  Android installer for confirmation while the VPN is disconnected.

- The daemon reports live outbound health, latency and configured backups for the active
  balancer groups through its local control API. The desktop app shows these results under
  **Routing System → Balancer health**, along with the latest member or backup selected
  for a connection and any decision that found no eligible outbound.

- Windows TUN now uses a dedicated persistent Windows Filtering Platform sublayer and
  filters as its fail-closed outbound guard instead of changing Windows Firewall profile
  defaults. Loopback, DHCP, Wintun traffic and explicit server/direct permits are allowed
  transactionally with bounded deduplicated permits, direct-permit revocation and stale
  filter cleanup on disconnect, crash recovery and repair.

- Save a verified desktop update package to Downloads for manual installation.
  The app checks the package again before saving and preserves any existing copy.

- Native profiles can set `security.post_quantum_policy`. Omitted policies and
  `warn` keep older peers usable. REALITY TLS profiles set to `require` refuse
  classical key exchange before application data is sent. Status reports the last
  verified exchange per observed outbound and reports peer authentication separately.

- Choose **Download update** in the desktop release notice to download and verify
  the exact offered package while the existing VPN connection continues running.

- The profile schema and routing importer can preserve outbound groups and probe settings.
  Local proxy, system proxy and the macOS and Linux TUN drivers support named VLESS
  paths and outbound groups in routing rules and as the final target. Set a probe URL
  to use `least_ping` for low latency or `least_load` for stable connections. Routed
  DNS and URL, latency and ping tests use the chosen outbound.

- Desktop builds with a configured signed release feed check the selected update
  channel on startup and every 30 minutes. Use **Core → Integrations** to change
  channels, turn off automatic checks, or check manually.

- macOS native profiles can request connection on Wi-Fi while the desktop
  app is open. The option defaults to off. Live verification is pending.

- **Connect** shows elapsed time and the current startup step. On macOS,
  helper-based TUN connections check server TCP access and local DNS in
  parallel before showing Active. Adjust the timeout in **Core → Connection
  limits** and reconnect.

- The Windows helper now reconciles product-owned network state from a bounded recovery
  journal after a crash or restart, logs structured redacted lifecycle events, restarts
  only when its binary image changes during an idempotent service install, and uses a
  versioned packet-frame header with strict malformed/oversized/over-MTU rejection. The
  helper probe is non-destructive and service stop cleans owned tunnel state before
  reporting stopped.

- A Windows NSIS installer definition and Tauri Windows bundle configuration now package
  the desktop app, all five core executables, the verified signed Wintun 0.14.1 DLL and its
  license. The installer refuses unsupported Windows builds and mismatched architectures,
  registers the owned `ordonnanz-helper` service, the `ordonnanz://` protocol handler, Start
  Menu shortcut and machine PATH entry, and removes only those owned entries on uninstall.
  Upgrade and uninstall were exercised on a Windows 11 ARM64 VM; no signing credentials are
  embedded in the repository.

- **Core → Connection limits → Advanced tunnel settings** lets you tune TCP
  buffers, queue depth and the tunnel polling interval. The panel shows capacity
  per connection and can restore the tunnel defaults. Save and reconnect
  to use the new values.

- **Test URL & ping** below Connect checks a website through the selected profile
  before or after connecting. It reports TCP setup time, HTTP status and total time
  to the response headers. HTTPS checks verify the website certificate.

### Fixed

- Identified TUN games and Gaming apps keep their UDP associations through
  quiet periods and priority changes. Core checks the local socket owner
  before releasing an idle association.

- Gaming now counts active Connections with recognized owners whether identified
  immediately or later. Discord helper processes count under Discord, and identified
  local proxy traffic appears in the selected title's totals.

- Testing the active profile with **Use current VPN** now sends probe traffic through that connection. Windows direct profile tests bind to the physical network once and report when that path cannot reach the server. Profile test details show the selected path and outcome.

- Desktop section shortcuts clear the previous section's outline when keyboard focus moves.
  In Connection, **2** moves focus to the **Test** panel.
- Desktop shortcuts move focus to the selected tab or action. They skip controls in
  hidden tabs and work only inside the frontmost dialog when dialogs are stacked.
  Closing **F2** hints restores the controls' regular keyboard labels.
- In narrow desktop windows, keyboard navigation closes the sidebar and moves
  focus to the destination. **F2** labels controls that are in view.
- Arrow keys, **Home**, and **End** move focus and selection between editor tabs
  in Profiles and Routing Core, as they do in the other desktop tab lists.

- Desktop action menus in Profiles and Routing Core close when you click the
  same button again, including in short windows where the menu needs to scroll.

- Routing Core accepts the managed Geosite tag added by Bypass Iran for its supplemental domain list.

- Windows Setup removes unused session executables after a successful upgrade.
  It keeps the installed version and any version still serving a session.
- macOS disk image updates keep the temporary rollback copy outside Applications
  so the old widget cannot be selected from a second app there.

- On macOS, the core allows more time for tunnel cleanup and the helper removes
  server firewall permissions in one update. The desktop clears an old cleanup
  warning after confirmed recovery or a new active connection.

- On macOS, reconnecting waits for the installed TUN helper without asking for
  administrator approval again. Reopening the window retries startup reads and
  leaves an existing background connection in control.

- The macOS widget requests an earlier retry for missing or stale data. Opening
  ordonnanz requests a refresh even when the VPN state has not changed.

- macOS installers preserve the desktop widget's sandbox permission and register
  the installed extension so a backup copy does not keep serving the widget.

- Windows desktop upgrades keep the network helper assigned to its existing user when setup runs as `SYSTEM`, so the desktop retains access after the upgrade.

- macOS TUN applies DNS settings for enabled network services in one system
  transaction. The helper saves the original addresses before applying DNS and
  restores them on disconnect or after a helper restart. If cleanup cannot be
  confirmed, the core retries and waits for confirmation before reporting that
  disconnect is complete.
- On macOS, the TUN helper checks socket availability without running
  firewall cleanup before connection.
- Core & app logs report how long each connection startup step took to help
  diagnose slow connections.

- Reopening the Windows launcher in the same session shows the running desktop window.
- Overlapping Monitoring and Routing System refreshes share the current collection. Routing System loads a fresh map after cleanup or route removal.

- Windows TUN keeps answering DNS requests after an app closes a UDP request before its reply arrives.

- Windows TUN checks DNS through the profile resolver at startup so Strict Route can keep blocking direct DNS queries.

- Windows TUN retries transient TCP echo failures once during startup and includes the reason in diagnostics when the check stays inconclusive.

- Routing System gives long interface, route and network diagnostic lists their own scroll regions.

- Core places the install and update action on the right. Routing System keeps Review cleanup visible and shows when no items are eligible.

- Routing System excludes macOS interface-scoped defaults from conflict warnings. Confirmed cleanup rechecks the selected orphan findings before acting.

- Connection and Profiles share the import dialog and its Add subscription action.

- macOS waits for the VPN endpoint on a restored network before rebuilding
  the tunnel. This wait no longer uses up the reconnect attempt budget.
- Connection diagnostics keep recovered failures in history and do not
  report a manual disconnect as a failed reconnect.

- The macOS tunnel helper releases its DNS listening port during disconnect so
  pending queries do not block an immediate reconnect.

- Connection shows Proxy and Direct traffic totals during a session and after
  disconnect, including zero bytes for unused routes.

- The CLI now reads Windows `XDG_CONFIG_DIRS` lists without splitting drive letters.

- The documentation website highlights only the current section among Docs,
  Tutorials and Architecture in the top navigation.
- Desktop status badges stay on one line, including in Network Testing when a
  job has a long result. Page and form actions align on the right in English.
- An unchanged legacy numbered shortcut preset keeps its modifier and adopts
  the sidebar order, including Connections at 3 and Logs & events at 8.

- System Monitoring now reports component process CPU, RAM, virtual memory, executable
  paths and disk counters on Windows using native process APIs instead of a Unix `ps`
  command. Linux reads full executable paths from `/proc/<pid>/exe` so long component
  names such as `ordonnanz-desktop` keep their proper role, and reads process I/O once per
  process.

- Logs & events appears under System in the desktop sidebar, and the default
  numbered navigation shortcuts follow the sidebar order.

- Long desktop Profiles test results stay within their column and keep status badges readable on one line.

- Fixed a client-core build error in outbound server address resolution.
  An integration test covers literal IPv4 and IPv6 server addresses.

- Routing rule Geosite and GeoIP inputs now load the standard rule-set catalog for
  suggestions, including `geosite-microsoft`, `geoip-microsoft` and attribute variants
  such as `geosite-microsoft@cn`; prefix matches rank first and already-added tokens stay
  excluded. Applying a route or connecting a profile now downloads missing standard
  `geosite-*`/`geoip-*` rule-sets into the cached catalog automatically.

- Direct rules that reference the Iranian `geosite-ir` or `geoip-ir` rule-sets now
  also match the `.ir` suffix, so national domains missing from the geosite list
  stay direct in system-proxy mode. Existing saved bypass routes migrate on daemon
  start, and the profile test hint now states that profile tests ignore Direct
  routing rules.

- Debian, RPM and Arch upgrade hooks preserve the running Linux helper while the
  package replaces its files. Legacy RPM removal hooks can still restart it.

- Reopening the desktop app preserves an existing connection on a core started
  with older probe settings. New probe defaults apply to the next core start.

- Windows TUN now reports a stopped packet channel even when there is no
  incoming traffic. A full receive queue no longer hides a helper read error.

- macOS Control Center clears pending toggles when connection data expires,
  the core reports an error, or widget actions are turned off.

- The macOS widget keeps the selected profile visible and rejects selections
  for profiles that have since been removed or hidden.

- macOS Permissions lets you choose the profile to install or remove. Removing
  all entries requires confirmation. A failed extension check no longer starts
  a lookup of signing identities.

- On macOS, native VPN mode stays unavailable when the extension is missing
  or the core has not confirmed support. Reconnect uses the same provider
  channel as the desktop app.

- The macOS desktop checks the native VPN session before reporting a successful
  connection and stops the provider if the core cannot attach.

- Native macOS VPN setup rejects ambiguous profile matches and invalid names.
  Installing another profile preserves the current tunnel's stop control.

- macOS extension status refreshes after changes in System Settings without
  interrupting a pending approval or hiding a required restart.

- The native macOS tunnel handles consecutive core messages and ignores
  delayed callbacks from earlier connections. Startup times out after 15 seconds.

- Desktop TUN startup now stops waiting for connectivity checks if packet
  processing exits. The daemon starts restoring network settings immediately.

- A slow DNS upstream no longer holds the shared cache lock while waiting for
  a reply. Other tunnel lookups can complete independently. The Connection
  screen no longer claims that every leak probe ran in every mode.

- The daemon and desktop host now raise their soft open-file limit so active
  connections and control requests no longer exhaust launchd's default 256
  descriptors (which surfaced as `EPROTOCOL: missing HTTP header terminator`
  when the control listener could not accept a connection). The Unix control
  listener also pauses briefly instead of spinning when descriptor exhaustion
  occurs.

- TUN TCP transfers now pause when a reader falls behind. This limits memory
  growth and avoids repeatedly copying queued data while the reader catches up.

- The shared local DNS resolver now bounds live requests across UDP and TCP
  (64 concurrent queries) and accepts at most 64 TCP connections at once. Excess
  queries receive SERVFAIL and extra TCP connections wait for a free slot instead
  of spawning unbounded tasks or blocking workers. The limits apply identically
  on Windows, Linux and macOS.

- Flows carried by the native macOS Network Extension now report their VLESS
  `Proxy` decision as soon as they start, so Connections shows live Proxy counts
  and per-decision traffic instead of leaving active flows Pending and their bytes
  under Unknown. TCP and UDP flows that close before a decision is observed remain
  Unknown rather than guessed.

- Opening DNS after an app update keeps the window usable when a background core
  still returns the earlier DNS status format.

- Desktop connection startup skips unrelated profile imports and reuses the selected
  configuration during tunnel setup. The status display refreshes faster during startup.

- Desktop users can cancel while connecting. Rapid profile changes no longer let a
  cancelled worker activate a stale session. Emergency recovery remains available
  during disconnect and can restart a stalled or exited app-owned core. The app
  checks that the core is idle after platform cleanup on Windows, Linux and macOS.

- Windows desktop installations now ship all five core executables — `ordonnanz.exe`,
  `ordonnanzd.exe`, `ordonnanz-helper.exe`, `ordonnanz-server.exe` and
  `ordonnanz-mcp.exe` — beside the desktop host and `wintun.dll`, so **Core → Install &
  PATH** finds every bundled source binary instead of reporting
  `Missing source binaries: ordonnanz-server, ordonnanz-mcp`.
- DNS queries and the desktop DNS tester now follow the same route-aware split DNS path as
  live TUN traffic: direct-routed names use the captured system resolver or the selected
  local resolver on the physical interface (macOS `IP_BOUND_IF`, Linux `SO_BINDTODEVICE`,
  Windows `AllowDirect` + `IP_UNICAST_IF`), while proxied names use the remote resolver
  inside the VLESS tunnel. Explicit local UDP presets work on macOS instead of being
  redirected to captured system DNS.
- TUN DNS on VLESS Vision profiles now works through encrypted DNS over the VLESS TCP
  tunnel. Profiles whose outbound cannot carry UDP automatically get public Cloudflare,
  Quad9 and Google DNS-over-HTTPS and DNS-over-TLS resolvers (and explicit `udp://`
  resolver lists get them as fallbacks), while `tls://` and `https://` resolver addresses
  are now supported for any profile. The DNS pipeline prefers the last working resolver,
  `GET /v1/dns` reports `udp_dns_available` and `encrypted_dns_fallback`,
  `POST /v1/dns/probe` reports which public DoH/DoT endpoint answers with latency, and
  the desktop DNS screen explains why plain DNS cannot work for these profiles and shows
  the live probe results.
- Local MCP HTTP now requires a dedicated `ORDONNANZ_MCP_TOKEN` and only permits
  validation and local protocol recommendations. Remote binding is removed.
  Use a trusted stdio host for changes. Each apply attempt consumes its confirmation.
- The new `protocol.select` tool ranks available server protocols from supplied
  network measurements without contacting a provider or changing the connection.

- RPM packages now resolve their runtime dependencies on both Fedora/RHEL-family
  (`iproute`) and openSUSE (`iproute2`) and accept `shadow-utils` or `shadow` for user
  creation, and the Fedora/openSUSE container check installs without skipping dependency
  checks. RPM, Arch and Alpine package builds now build only the five core binaries
  instead of the whole workspace, so headless package builds no longer require desktop
  GUI development libraries. The Alpine verification script now actually runs inside
  Alpine (fixed Docker stdin forwarding and the builder home directory), and container
  source snapshots exclude local state, reference trees, dependencies and build artifacts.
- The macOS desktop widget now shows a live "Updated …" timer for the last status write,
  session and lifetime upload/download traffic, active connection count, and quick actions
  for connect/disconnect, switching to the next valid profile, and opening the app
  (UI-52). The Control Center/menu-bar toggle now applies immediately: the App Intent
  records a short bounded pending state and reloads controls/timelines, and the desktop
  host clears that pending state only after writing the confirmed snapshot, so the control
  no longer needs Control Center to be reopened to show the new state.
- GNOME/KDE on Linux can optionally hide a question-mark/limited connectivity indicator
  while a TUN session is active. NetworkManager's connectivity probe is bound to the
  physical interface, so the guard firewall must drop it. The new **Settings → Linux
  desktop** switch (`connection.linux_networkmanager_connectivity_workaround`, **off by
  default**, Unix/Linux alternative only) asks the helper to temporarily suspend
  NetworkManager's connectivity check through its D-Bus property (allowed only for the
  helper user by a packaged polkit rule) and restore the previous value on disconnect or
  after a helper crash/restart. Normal Linux connections do not use this workaround and no
  direct-egress exception or firewall change is introduced.
- Linux TUN-only network tests (including the Connection screen's **DNS test**) no longer
  time out with `DNS test timed out`: once the Linux tunnel is active, the daemon's
  control-plane outbound copy now carries the same transport socket mark as the tunnel
  dialer, so DNS/URL/speed tests and the local proxy dial through the physical route
  instead of looping into the TUN device. The profile server is resolved once and reused
  for the driver permit/dial, and the three bring-up leak probes (DNS, STUN, canary) run
  concurrently instead of serially so a slow probe no longer stretches tunnel bring-up by
  multiple timeout windows. DNS-test timeout layering now lets the specific resolver error
  surface instead of racing a generic outer timeout.
- Linux connections no longer ask for the administrator/polkit password on every
  operation. The helper remembers the first successful approval for that user in the
  helper-owned mode-0600 `/var/lib/ordonnanz-helper/authorized-uids` file (directory mode
  0700, created by systemd `StateDirectory=` or the distro package scripts), so later
  connections, disconnects and desktop restarts do not reprompt until an administrator
  deletes that file and restarts the helper; denied attempts are never remembered and
  unsafe/corrupt files fall back to a fresh polkit check.
- Linux DNS no longer triggers two extra polkit prompts on connect and one on disconnect:
  the unprivileged daemon uses the helper's nftables port-53/853 capture at `10.0.0.1`
  instead of invoking privileged `resolvectl`/`resolvconf` commands, and stale resolver
  state is discarded without running privileged commands. A root-run daemon still
  configures systemd-resolved, openresolv or a snapshotted `/etc/resolv.conf`.
- The Linux helper service now stays listening after a session `Request::Shutdown` or
  client disconnect instead of exiting cleanly (where systemd's `Restart=on-failure` left
  no helper socket for the next connect), tears down all routes/firewall/TUN state between
  sessions, and resets the IPC snapshot sequence for each new connection.
- Desktop startup and exit now use bounded daemon settings/status calls, so a slow or
  wedged daemon cannot block the app window from opening on reopen or block safe close.
- Launching the desktop app again now activates the existing process through an
  owner-only `desktop.sock` beside the control socket and restores/unminimizes
  its window (important when the first window was closed to the tray or hidden), instead of
  spawning another daemon/window; stale activation sockets are replaced safely, and
  deep-link launches keep their normal path.
- Linux builds and the Ubuntu VM source bundle are warning-free: macOS-only helpers,
  parsers, imports and no-op signing stubs are cfg-gated behind their actual target
  platforms instead of lingering as dead code on Linux, and the source archive is written
  without macOS extended-attribute or AppleDouble pax headers so extracting it with GNU
  tar produces no "Ignoring unknown extended header keyword" warnings.
- Desktop-managed Linux connections no longer end with inconclusive `LI-4`, `LI-11` and
  `LI-13`: the desktop host now starts the bundled daemon with the documented leak-probe
  targets (`--probe-dns 1.1.1.1:53`, STUN `74.125.250.129:19302`, TCP echo canary
  `45.79.112.203:4242`, canary domain `example.com`, 15s probe timeout) instead of leaving
  all probe options unset. A managed daemon started with an older probe configuration
  (including a legacy `core.pid` without `probe_config`) is torn down and respawned with
  the current targets. `ordonnanzd serve` also defaults to those targets when the probe
  flags are omitted.
- Linux helper protocol upgrades and package upgrades: maintainer/install scripts
  (`postinst`/`post_upgrade`, RPM `%post`, OpenRC `post-install`, and the Ubuntu VM script)
  restart an already-running `ordonnanz-helper` service so the live process runs the newly
  installed binary instead of rejecting newer IPC requests such as `MarkSocket` as malformed.
- Desktop host crash cleanup no longer leaves orphaned core daemons: the host now starts its
  managed `ordonnanzd` with a watched stdin pipe (`--watch-stdin`), so if the app crashes,
  is force-quit or its parent process is killed, the daemon performs its normal graceful
  teardown (active session down, system-proxy restore, control-socket removal) and exits.
  Enabling Keep core running in background writes `keep` to detach the watcher before exit;
  interrupted test runs likewise use the watchdog instead of leaving `target/debug/ordonnanzd`
  processes behind.
- Linux helper authorization no longer fails with polkit `NotAuthorized` when the
  non-root `ordonnanz-helper` service checks the daemon peer: the shipped
  `org.ordonnanz.helper.manage` action now carries the
  `org.freedesktop.policykit.owner=unix-user:ordonnanz-helper` annotation, allowing polkit
  to run the authorization prompt for the daemon's identity. Packaging checks and helper
  tests assert the annotation, and the Ubuntu VM script verifies it.
- Desktop window controls now work reliably on Linux and other platforms: the host reads the
  saved window/tray behavior at startup and the webview pushes saved settings after load,
  Save, Reset and Restore; **Close to tray** is off by default and only hides the window when
  the tray actually initialized (otherwise closing quits); native title-bar controls are
  explicitly enabled, the main window is clamped to the monitor work area so its controls stay
  reachable, and `show_main` restores minimized windows. Tray setup failure is non-fatal.
- Desktop layout no longer overflows horizontally on narrow or scrolled windows: the shell
  drawer breakpoint moved to 1024px, the shell, panels, tabs, dialogs and table wrappers
  constrain inline size with `min-inline-size: 0`, and page-level horizontal overflow is
  clipped while tables keep their own scroll regions.
- Platform-specific desktop UI is now omitted on other operating systems instead of being
  shown or disabled: macOS widgets/controls settings tab and backup section, native macOS VPN
  connection mode/tip, macOS permissions/signing panel, Linux distribution readiness panel,
  and mismatched macOS/Windows/Linux PATH instructions and diagnostics copy are gated by a
  shared platform helper. Added the permanent rule to `AGENTS.md`.

### Changed

- Connections shows routing outcomes in a table with neutral row separators.

- Desktop dialogs align dismissal at the start and confirmation at the end.
  Status labels use a tinted background and dotted border across connection,
  routing, testing and other operational views.

- Desktop Profiles now groups profile creation, subscription setup and imports
  into dialogs. The editor changes fields by protocol and can fill them from a
  pasted link. Quick import suggests a name from the link.
- The Profiles table has movable columns saved in Appearance backups, row
  actions for edit, move, copy, export and deletion, and selected-profile
  URL, ping, DNS, TCP and UDP test results.
- Profiles column settings open in a dialog with **Done** at the right in English.
- Installed-client import reads nested VLESS settings from saved database
  profiles.
- Profiles uses popovers for Add and row actions. Subscription settings open
  in a dialog, and subscription cards group update and edit on the right.
  Profile and subscription dialog actions align right in LTR, with dismissal
  on the left.

- Desktop Connection starts with **Groups** and **Active profile**. Local groups
  support import and link/QR export on the page. Subscription groups refresh
  from their links, and their profiles can be copied to local groups. Local
  profiles can move between local groups.
- Connection keeps URL and TCP ping testing in **Test** and folds the full suite
  under **Advanced**. **Traffic Proxy** and **Traffic Direct** show separate
  session totals. The **Shortcuts** dialog replaces the page shortcut bar and
  lists shortcuts for the current page first, with search across all pages.

- Automatic build-artifact cleanup now keeps compiled caches whenever possible: over budget
  it trims `target/debug/incremental` and `target/release/incremental` first, then debug
  artifacts, then release artifacts, and only then the remaining regenerable outputs instead
  of wiping all of `target/` and forcing a cold rebuild. Dev/test builds emit line tables
  only (`debug = "line-tables-only"`) for workspace crates while dependencies and build
  scripts/proc macros omit debug info (`debug = false`, `opt-level = 0` build overrides),
  keeping file/line backtraces for project code while reducing debug artifact size and link
  time. `cargo xtask macos-setup` also builds the five release core binaries in one cargo
  invocation, so a clean checkout can bundle the app without a pre-populated
  `target/release`.
- Linux TUN sessions now use the same routed flow dialer and session lifecycle as macOS:
  every TCP/UDP flow follows the active runtime routing rules, bypass overlay and domain
  cache instead of tunneling every destination through VLESS, reports direct/proxy/reject
  decisions to the shared flow ledger and observer, and hot-reloads profile or bypass
  changes live. Direct bypass flows ask the Linux helper for a per-destination nftables
  permit and priority-90 `lookup main` policy rule and bind the daemon socket to the
  physical default interface with `SO_BINDTODEVICE`; reject flows fail closed without
  opening a socket. The Linux helper installs its guard drop rule before route mutation,
  adds the server permit last, and restores direct rules, routes, firewall and resolver
  state on teardown. Shared session orchestration (profile/runtime build, DNS resolver,
  routed flow loop, probes, watcher and teardown) now lives in one daemon module used by
  both Linux and macOS while each platform keeps device acquisition, helper calls,
  route/firewall/DNS operations and direct-egress binding/permit.
- TUN-mode split DNS: captured DNS now selects a local slot for direct-routed names and a
  tunneled slot for proxied names (explicit DNS rules and `detour` tags take precedence,
  and fallback candidates stay on the same path). On macOS the daemon captures the system
  resolver servers before DNS capture, adds helper direct permits for them, binds local
  resolver sockets to the physical default interface, reads the physical default route from
  the routing table so the helper's own scoped/split routes are ignored, and the TUN-only
  local resolver answers direct names locally while proxied names leave through the VLESS
  tunnel; unsupported resolver schemes still fail closed.

- Linux TUN socket marking moved behind the privileged helper: the unprivileged daemon
  passes open socket descriptors over its authenticated helper connection (`SCM_RIGHTS`);
  the helper verifies each descriptor is a socket and applies only the allowlisted
  transport/DNS `SO_MARK` values. The daemon no longer requires `CAP_NET_RAW` or
  `CAP_NET_ADMIN` for TUN-only transport protection on Ubuntu or other Linux distributions,
  and missing helper authorization or mark failures remain fail-closed.

- Linux helper authorization and services follow ADR-0023: `/run/ordonnanz/helper.sock` is
  reachable for per-peer authorization (socket mode 0666 under a helper-owned 0755
  directory; kernel `SO_PEERCRED` plus polkit `pkcheck` from fixed absolute paths, explicit
  fail-closed denial with no setuid/sudo shortcut), client disconnect or helper exit removes
  routes/firewall/TUN state, the systemd helper runtime directory is traversable (0755), and
  OpenRC services supervise the daemon and helper as dedicated `ordonnanz`/`ordonnanz-helper`
  users with explicit paths and shared directory ownership. Linux profiles remain
  app-managed ordonnanz profiles and do not appear in NetworkManager VPN menus.

- macOS network setup is discovered per Mac and per active network instead of using fixed
  interfaces or gateways: the helper re-reads the physical default-route interface/gateway
  from the routing table on every tick (ignoring the tunnel's own scoped and split default
  routes, so its server permit and fail-closed block no longer flap while connected), server
  and direct-bypass routes use that discovered gateway, direct sockets query
  the current physical default-route interface for `IP_BOUND_IF` on each flow, helper installation
  is per-user/per-uid, and captured DNS snapshots each enabled network service's original
  DNS servers and restores them on teardown instead of clearing custom DNS. Only the
  internal TUN point-to-point addresses and the profile-less fallback resolver
  (`udp://1.1.1.1:53`, overridable in the profile) remain constants.

### Added

- Users can now select **Remote DNS** (proxied names) and **Local DNS** (direct names)
  independently, saved as daemon DNS preferences. Remote choices include Automatic plus
  Cloudflare, Quad9 and Google over DoH, DoT or UDP; local choices include System DNS and
  Cloudflare, Quad9 or Google UDP. Plain UDP remote choices are refused on TCP-only profiles
  such as VLESS Vision. `GET /v1/dns` reports selectable options, effective local/remote
  server paths and DNS rules, `POST /v1/dns/preferences` saves choices and reconnects an
  active tunnel to rebuild its split DNS path, and `POST /v1/dns/query` returns each query's
  route outbound/rule/stage, resolver address, path and latency. The desktop DNS screen adds
  resolver selectors, an explicit local-versus-remote DNS network path map, and a multi-site
  query tester that shows each site's route, resolver and path. Split DNS local bindings and
  system DNS capture cover macOS, Linux and Windows.

- Desktop demos and illustrated walkthroughs now accompany tutorials and book
  sections. Each caption gives the topic, version, date and running time.

- The documentation now offers a desktop walkthrough, an offline routing lab,
  symptom-based troubleshooting and a server recovery checklist. The website
  compares connection modes and links each learning path to a verification step.

- Desktop guided onboarding now walks through a first-run welcome, live readiness
  checks (local service plus platform-specific TUN/helper/system-proxy/native-profile
  capabilities), connection-mode choice with unsupported modes disabled for exact
  reasons, and a final profile/next-steps summary. The wizard opens automatically on
  first launch, can be skipped at any time, and is always available again from
  **Settings → Onboarding** (“Run onboarding again” / “Skip onboarding”) and from the
  Permissions page. Completion/skip state is stored locally for this desktop and never
  fakes daemon readiness. Windows desktop builds now compile with macOS-only surfaces
  gated out, expose the production `custom-protocol` frontend build, resolve the sibling
  `ordonnanzd.exe`, pass the Windows helper pipe to the managed daemon, clamp the window
  after showing it, and tolerate bursty Windows control-pipe reconnects.
- Windows per-user system proxy is now supported for `system-proxy`, `tun+system-proxy`
  and local-proxy-combined modes: `WindowsSystemProxy` applies HTTP/HTTPS/SOCKS settings
  through WinINET per-connection options with settings-changed/refresh notifications,
  snapshots the previous registry values plus connection flags (PAC and auto-detect
  included) before mutation, verifies readback, rolls back partial failures, and restores
  the exact snapshot on disconnect or crash recovery. Machine-wide policy
  (`ProxySettingsPerUser=0`) and inaccessible policy keys are reported honestly without
  overwriting settings; stale matching loopback proxies are cleaned by orphan recovery;
  `connection.system_proxy` is now enabled on Windows when WinINET per-user settings are
  usable, and the Windows network map parses SOCKS entries. WinHTTP-only apps that ignore
  WinINET are a documented limitation. The Windows Permissions page now exposes a
  Windows-only helper-service card with a native Windows UAC elevation action
  (`ShellExecuteExW` runas, no terminal or command window), and all Windows child processes
  (managed daemon, PowerShell/service helpers and status probes) run with
  `CREATE_NO_WINDOW` so opening the app no longer flashes a `cmd` window. `TUN only`
  already provides full-device Windows VPN capture through the helper-owned Wintun adapter;
  the separate Native Windows VPN profile in Windows Settings requires the signed MSIX VPN
  plug-in package and is not offered until that package is available.

- The desktop app is now keyboard-complete on every screen: `pageShortcuts.ts` adds
  page-scoped section, action and field shortcuts for Connection, Profiles, Logs & events,
  Connections, Testing, Routing Core, Routing System, Route tester, DNS, Core, Settings,
  Permissions, Diagnostics and Monitoring, each bound to its target element through
  `data-shortcut` and executed as click, focus or section jump by `shortcutEffects.ts`.
  `desktop.element-hints` (`F2` by default) temporarily labels every visible interactive
  control on the current page with a unique single-key hint (and updates
  `aria-keyshortcuts`), so even controls without a dedicated page shortcut are reachable;
  Escape, click, scroll or resize cancels it. `F1` and the header **Shortcuts** button open
  a searchable overlay directory showing the current page first, the desktop app, every
  page and the terminal dashboard; Settings → Shortcuts contains the same complete
  searchable directory grouped by Desktop app, every page and terminal next to the
  recorder/reset/conflict controls, and only renders its rows when that tab is open. Sidebar
  navigation, the header help button and `[data-shortcut]` targets expose
  `aria-keyshortcuts` when shortcuts are enabled. Platform-specific page actions (macOS
  widgets, Native macOS permissions, Linux desktop) are omitted from the directory and
  conflict checks on other operating systems, and duplicate validation remains contextual
  per desktop, terminal and page scope.
- Added the GitHub Pages documentation site under `website/` (Docusaurus 3.10.2 with
  the classic theme and local search): token-based light/dark design reusing the project
  palette, home page, synced docs/guides/ADRs, four tutorials, a connection guide, three
  blog posts, `/releases` download/build page, `/agents` portal and canonical agent guide.
  `website/scripts/sync-docs.mjs` keeps `docs/` and `docs/book/src` as the source of
  truth and generates Markdown copies plus `llms.txt`, `llms-full.txt`, raw `AGENTS.md`
  and project skill files; `verify-build.mjs` checks routes, links and base URLs.
  `.github/workflows/pages.yml` builds on pushes/PRs and deploys main with the official
  GitHub Pages Actions. README, docs hub and book documentation map link to the site.
- Added a documentation hub and end-to-end project documentation: `docs/README.md`
  (navigation and source-of-truth map), `docs/IMPLEMENTATION.md` (infrastructure-to-UI
  component/entry-point inventory, state paths, API surfaces and verification limits),
  `docs/FLOWS.md` (startup, profile/subscription import, routing, connect/probes/teardown,
  TUN/proxy/DNS/ledger, network map/orphan/import, server API and UI flows),
  `docs/COMPATIBILITY.md` (own-core rationale, data-only config import, oracle isolation,
  licence/provenance and honest interop limits), `docs/DECISIONS.md` (ADR digest,
  supersession and open/deferred decisions) and `docs/UI-MAP.md` (desktop screens, routes,
  modals, APIs and tests), plus validated editable system-overview and connection-lifecycle
  Excalidraw diagrams. `README.md` and the book now link to the hub and a new Documentation
  map chapter.
- macOS widgets and Control Center controls now have a shared App Intents action layer
  (`macos/Shared/Sources/NativeSurfaceActions.swift`) with truthful failure results and a
  headless background execution path (UI-51). On systems where ordonnanz runs from its app
  bundle, the host installs a per-user LaunchAgent
  (`org.ordonnanz.desktop.surfaces`, `--native-surfaces-agent`) that shares a single-writer
  ownership lock with the desktop host worker, keeps the daemon core available, refreshes
  the bounded status snapshot, executes queued connect/disconnect/toggle/switch-profile
  commands through the typed daemon bridge, clears pending Control Center state and reloads
  WidgetKit/Control Center timelines even while the desktop app is closed. When the agent
  is unavailable the embedded host worker remains the fallback, and stale/unavailable
  snapshots still fail closed instead of claiming success.
- The macOS desktop widget now shows a selectable profile list instead of a cycling profile
  switch button. Medium and large widgets list valid profiles as individual selection
  buttons with a selected highlight; selecting a profile persists it as the daemon's
  `native_surfaces.target_profile` (switching the active connection when already connected),
  and the widget's Connect button connects the selected profile. The large family shows the
  full list alongside status, live update timer, traffic and quick actions.
- `ordonnanz tui` is now a real keyboard-driven terminal dashboard built on the pure-Rust
  `ratatui` + `crossterm` stack (Linux, macOS and Windows terminals), replacing the
  frame-printing placeholder. It opens an alternate-screen UI with Dashboard, Profiles,
  Connections and Logs tabs, a shortcut help overlay, live refresh, profile activation and
  connect/disconnect actions over the daemon control socket; `--once` and `--json` keep the
  deterministic snapshot output for scripts and pipes. The dashboard uses a modal layer for
  keyboard shortcuts help, a confirmation dialog before connecting, disconnecting or
  activating a profile, a profile/connection details dialog (`d`), and clear result/error
  messages after actions; while a modal is open it owns the keyboard (Enter/y confirms,
  Esc/n cancels, Esc closes) and `Ctrl+C` still quits. Keyboard shortcuts are shared with the
  desktop app through the new `shortcuts` settings section (`enabled`, `show_hints`,
  per-action `bindings`, defaulted and included in selective/encrypted settings backups and
  daemon validation), so keyboard-only users can navigate, connect and quit without a mouse.
- Shortcut defaults and labels now follow the operating system: macOS uses Command (⌘) for
  screen navigation (`⌘1`…`⌘0`), `⌘,` for Settings and `⇧⌘C`/`⇧⌘M`/`⇧⌘P`/`⇧⌘D` for
  connect/monitoring/onboarding/diagnostics, while Windows and Linux use the corresponding
  Ctrl chords and `Ctrl+,`; macOS hints display `⌘`/`⌥`/`⇧`/`⌃`. Settings store only
  overrides so each OS resolves its own defaults, and daemon validation checks the effective
  map (defaults plus overrides) for duplicates. The terminal dashboard adds Vim-style keys
  (`j`/`k` down/up, `h`/`l` previous/next tab, `g`/`G` first/last tab) controlled by the
  **Enable Vim-style terminal keys** switch (on by default). Up/Down arrows move the
  selection and Left/Right arrows switch tabs as fixed terminal navigation, so movement also
  works on macOS when configurable shortcuts are disabled or rebound.
- The desktop app has a working in-app shortcut layer and a dedicated **Settings →
  Shortcuts** tab: `F1` opens a searchable shortcut help overlay, platform-default
  `⌘1`…`⌘0` (macOS) or `Ctrl+1`…`Ctrl+0` (Windows/Linux) jump between screens, `⌘,` or
  `Ctrl+,` opens Settings, and the connect shortcut connects or disconnects. The page lets
  you toggle shortcuts, hints and Vim-style terminal keys, record
  a new key combination for every desktop or terminal action, clear a binding, reset one or
  all shortcuts, and warns in plain language about duplicate bindings before saving; keys are
  ignored while typing in a field. The sidebar shows the active key hints, and all desktop and
  terminal bindings are stored in the daemon settings document.

- Windows privileged helper service foundation: `ordonnanz-helper` now has a Windows SCM
  service entry point and idempotent lifecycle commands (`install`, `start`, `stop`,
  `uninstall`, `status`, and `probe` for a local connectivity check). One-time elevated
  `ordonnanz-helper install` registers only the fixed `ordonnanz-helper` service with
  automatic start, restart recovery and the installing user's owner SID; it reuses the same
  service on later connections instead of asking for another UAC prompt, and removes only
  that service on uninstall. The helper listens on a local owner-ACL named pipe with
  `LocalSystem`, `Administrators` and the explicit owner SID DACL entries, verifies the
  connecting process's Windows user SID and optional session before reading any frame, and
  carries the versioned `ordonnanz-ipc` request/reply envelope with bounded framed messages.
  The daemon reports `connection.windows_helper` with plain-language installation guidance
  and status, while Windows TUN session operations remain honestly capability-disabled until
  the Windows TUN task lands. Hermetic tests cover configuration/script validation and
  idempotence, pipe path/DACL and peer-SID/session rejection, and framed request validation.
  A real Windows 11 ARM64 (build 26200) VM run verified one-time elevated install, repeated
  idempotent install/stop/start/uninstall, service probe reconnects, owner-SID pipe ACL and
  rejection of an unauthorized client with `PermissionDenied`.

- Windows standard TUN baseline: the Windows helper now owns the Wintun adapter and streams
  bounded packet frames over two owner-ACL local named pipes (`...-packets-down` and
  `...-packets-up`), while the unprivileged daemon runs the shared session orchestration,
  routed dialer, domain cache and flow observer. Bring-up applies the fail-closed firewall
  guard, baseline default route plus IPv6 blackhole, NRPT capture to the daemon loopback
  resolver on port 53, and the server/direct permits in order; direct flows bind with
  `IP_UNICAST_IF`/`IPV6_UNICAST_IF` and a physical permit route; probes gate active status
  strictly; clean disconnect restores the exact snapshotted Windows Firewall profile actions,
  removes owned routes/NRPT/rules and closes the adapter; and `ordonnanz-helper repair`
  recovers the fail-closed state after a daemon crash. `connection.tun` on Windows reports
  the baseline `tun` and `tun+local-proxy` support only when the helper pipe is configured;
  WFP/split-route/split-DNS/strict-route/system-proxy/native-VPN work remains scheduled under
  `WIN-03`..`WIN-09`. Service install accepts `--wintun-dll <absolute-path>` and the helper
  resolves a sibling `wintun.dll` by default. Verified live on a Windows 11 ARM64 build 26200
  VM with the official signed Wintun 0.14.1 ARM64 DLL and an ARM64 integration test covering
  proxy/direct/reject flows, captured DNS, IPv6 policy, probe gating, ledger fields/bytes,
  normal teardown, forced probe failure, crash recovery and exact host restoration.
- Blocked flows now always report zero bytes in the connection snapshot, session per-decision
  totals and traffic counters. The routed dialer reports its direct/proxy/reject decision
  synchronously before the dial future runs, so bytes buffered before a rejected dial cannot
  be counted as blocked traffic.

- Build-artifact hygiene: `cargo xtask clean [--dry-run] [--if-over-mb <N>]` removes
  regenerable outputs (`target/`, UI `dist/` bundles, native `.build/` and Android
  Gradle/build trees, `.DS_Store` files) while keeping source, `.git`, `.local`,
  `node_modules` and the read-only reference tree. Build-producing xtask commands
  (`check`, `build`, `test`, `bindings`, `package`, `reproducible`, `macos-setup`) now
  enforce `ORDONNANZ_CLEAN_BUDGET_MB` (default 10240 MiB) after they finish, and
  `cargo xtask build` / `cargo xtask test` wrap the matching Cargo command with the same
  guard.

- Automatic orphan cleanup with safety checks in the client daemon. Detection now records
  process parents and identifies leftover proxy-core processes whose parent exited when no
  running client app owns them and no installed service manages them, plus stale loopback
  system-proxy endpoints where nothing is listening. Removable leftovers are processed on a
  30-second background sweep: orphan processes get SIGTERM then SIGKILL if they persist,
  and stale loopback system proxies are cleared only on macOS for non-ordonnanz ports;
  every target is re-checked just before removal, processes or settings owned by a running
  client (by parent chain or application bundle path) and installed services are always
  kept, default routes through a tunnel interface are reported as manual or protected, and
  every cleanup action is recorded in daemon logs/events. `GET /v1/network/map` exposes an
  `orphans` list (removable, protected or manual with plain-language reasons) and Routing
  System shows an orphan-leftovers section.

- Import profiles from other installed VPN/proxy clients: `GET /v1/import/sources` lists
  readable client data sources with per-profile importable/skipped details, and `POST
  /v1/import/clients` copies selected or all importable profiles into ordonnanz through the
  shared configuration validator (with loss notes). Supported sources are a read-only
  SQLite profile database (sing-box-shaped outbound records) and a per-profile JSON folder
  (best-effort field mapping); new profiles get unique names and 0600 files, credentials
  never appear in listings or errors, and an opt-in `delete_source` flag (default off,
  true only for standalone profile files, never the shared database) deletes imported
  source files after a successful import. The desktop Profiles screen adds an **Import
  from other VPN apps** panel with plain-language delete-source choice and result summary.

- System → Core page: a dedicated desktop screen under System installs the bundled
  ordonnanz core binaries (`ordonnanz`, `ordonnanzd`, `ordonnanz-helper`,
  `ordonnanz-server`, `ordonnanz-mcp`) into a per-user bin directory, installs five manual
  pages plus the complete README and user guide pages, and reports installation state
  honestly (missing source binaries stay visible with a clear error instead of a fake
  success). After installation it shows the PATH option for the platform: zsh and bash
  shell profiles on macOS/Linux (idempotent marked block that preserves the rest of the
  profile and its permissions) or the Windows user PATH environment variable
  (`HKCU\Environment`) on Windows. Daemon-backed settings moved out of Settings into Core:
  Connection, Connection limits, Testing defaults, Subscriptions, Logging, Integrations
  and the background core behavior toggles (Keep core running in background, Reconnect
  automatically); Settings now contains appearance, language, window/tray, macOS widgets
  and controls, backup/restore and tips. The macOS app bundle embeds the CLI, server and
  MCP executables beside the daemon and helper so the Core installer has a complete source
  payload.

- Desktop Appearance now offers a **System** theme card alongside Daylight, Midnight, Frost
  and High contrast. Selecting it stores `theme_pack = "system"` with System appearance so
  the interface follows the operating system between the base light (Daylight) and dark
  (Midnight) palettes; the daemon accepts the new value for settings save, backup and
  restore, while choosing a pack card still applies that pack's native appearance mode.

- Routing Core now uses a single-column page layout at every width, including desktop, so
  its editor and outbounds table use the full content width; reset choices stack as
  full-width option rows. The Add/Edit outbound modal keeps its header and footer fixed
  while the form body scrolls, shows an error summary banner when saving with invalid
  fields, caps field grids at two columns on desktop and one column on narrow screens, and
  the outbounds table adds row headers, a keyboard-focusable horizontal-scroll region and
  state-colored inline test results.

- Routing Core now warns when no proxy outbound exists or the final fallback is `direct`
  (or unset), explaining that unmatched traffic bypasses the tunnel, and offers two resets
  with their differences spelled out: **Reset to default** keeps existing outbounds,
  custom rules and bypass rules (for example Bypass Iran), adds or selects a proxy
  outbound, repairs rules that reference a missing outbound tag and makes that proxy the
  final fallback; **Full reset** confirms first, rewrites the whole routing document to an
  empty default and deletes every custom outbound, routing rule and bypass rule. The reset
  section also clarifies that toolbar **Reset changes** only discards unsaved edits.

- Routing Core outbounds now use a guided modal and a responsive table: **Add outbound**
  opens a wide dialog for where the outbound connects (protocol, tag, server, port and
  credentials), security and transport, an optional final fallback and an optional routing
  rule (hostnames, domain suffixes, IP/CIDR, GeoIP, Geosite and network), plus a live test
  section. The table lists protocol, server, security/transport, rule/final usage and
  Edit/Test/Remove actions with inline reachability results. `POST /v1/outbounds/test`
  performs a timed daemon-side DNS + TCP reachability check and reports latency or a
  failure without sending traffic or using credentials; the dialog can also dry-run the
  daemon checker on the draft before saving. With an empty outbounds list the UI now
  states explicitly that no proxy path is created automatically and unmatched traffic uses
  the final fallback (`direct` by default).

- Routing Core fields now offer type-aware autocomplete and live syntax checks: rule
  value inputs are token comboboxes with per-field suggestions (domain, domain suffix,
  keyword, regex, IP/CIDR, GeoIP, Geosite, process name) and keyboard add/remove; the
  protocol field suggests sniffed protocol names; outbound detour suggests other tags;
  invalid values show inline errors and are rejected before adding, while a live
  Document syntax checks panel reports duplicate/empty tags, invalid ports, bad regex/IP/
  CIDR/domain values, self/undefined references and catch-all rules before daemon validation.

- Routing System lists other VPN and proxy software found on this computer. `GET
  /v1/network/map` now returns `detected_apps` (name, kind, running state, pids, local
  ports, path, detection sources and plain-language evidence) and `conflicts`. A read-only
  signature catalog of common third-party proxy cores, VPN clients and proxy panels is
  matched against running processes, local listening ports and installed applications,
  services and binaries on macOS, Linux and Windows; missing tools or permission gaps are
  reported as notes instead of being guessed. The desktop **Other VPN and proxy software**
  panel shows each finding as running or installed only, and adds warning notes when the
  operating system proxy points at another local proxy, another process listens on
  ordonnanz's local proxy port, or the default route goes through a tunnel interface while
  ordonnanz is not connected. Detection never stops, changes or inspects other software.

- Routing Core now opens in a visual editor by default: it shows a flow preview canvas
  (Device & apps → Routing Core rules → Direct / Proxy outbounds / Blocked outcomes), lets
  users add, configure, rename and remove outbounds with all protocol/security/transport
  fields (masked credential fields with per-field eye controls), build ordered routing rules
  for every match field (domain, suffix, keyword, regex, IP/CIDR, geoip, geosite, network,
  protocol, process name), choose the final fallback, validate/apply or reset, and open the
  Connection screen; Advanced JSON remains available as an explicit tab and is the default
  when the desktop interface mode is Advanced.

- Routing System network flow overview is now an interactive flow-chart canvas: DOM nodes
  connected by SVG paths with arrowheads and edge labels, deterministic layered layout
  (Device & apps -> TUN/Local proxy/OS proxy -> Routing Core -> Direct/Tunnel/Blocked outcomes
  -> Internet/OS network), state-colored active/configured/inactive/blocking nodes and edges,
  query highlight/dim, drag/arrow-key panning, zoom/fit/reset controls, focusable node buttons
  with selectable detail, a reduced-motion path and a full table fallback for nodes, edges and
  route matchers.

- Shared flow search and filter semantics across Connections and Routing System: whitespace-separated
  AND tokens support `tcp`/`udp`, `direct`/`proxy`/`blocked`, IP literals, IPv4/IPv6 CIDR
  prefixes and case-insensitive matches over domain, app name/executable path, outbound,
  rule index/stage and close reason without searching payloads or secrets. Connections adds a
  quick outcome selector, matched/total flow counts, an active-filter summary with reset and
  active tokens on zero-match states; Routing System searches and highlights matching rules,
  capture layers and outcome lanes, explicitly reports live-flow filtering unavailable while
  the core is offline while saved rules/OS map still search, and opens Connections with the
  applied query through `#connections?q=...`.

- The Connections screen now renders the live flow ledger: outcome summary cards for
  direct/proxy/blocked/pending/unknown active and session counts with session bytes, clearly
  labeled live rates and session/lifetime totals, a bounded per-app session usage table with
  resolved paths/PIDs and explicit Unknown app/pending/unsupported attribution states, active
  flows with ingress, endpoints, domain, decision/outbound, rule/stage, live bytes and age,
  and recent closed or blocked attempts with zero bytes and close reasons. Pause/resume,
  stale/error banners, legacy daemon payload fallbacks, RTL and responsive table scrolling
  remain supported.

- Best-effort local process attribution for live flows: `/v1/connections` and `/v1/spans`
  move flows from `pending` attribution to `resolved` app identity (name, full executable
  path, bundle id where known, PID) using macOS libproc or Linux `/proc` socket/process
  tables on a bounded worker queue, or explicitly stay `unknown`/`unsupported` on misses,
  permission failures, excluded daemon/helper/desktop processes or platforms without an
  adapter. Already-metered bytes move once into the resolved per-app aggregate;
  `visibility.app_attribution` reports platform capability honestly, and paths/names never
  enter routing logs, event logs or persisted state.

- Cross-distribution packaging model: `packaging/artifacts.json` now splits common files, `systemd_files` and `openrc_files`, Debian/Ubuntu, RPM (Fedora/RHEL/openSUSE) and Arch definitions declare runtime dependencies (`iproute2`, `nftables`, suggested polkit/openresolv) and install only the matching init files; maintainer scripts create service users, config/state directories with modes, stop/disable services on removal, and purge data/users on Debian. Added `tests/e2e/distro-matrix.sh` with per-distro container scripts (Debian/Ubuntu/Fedora/openSUSE/Arch, plus Alpine delegation) that exit 77 when Docker is unavailable, and expanded xtask packaging validation/tests.

- Alpine Linux package support: `packaging/apk/APKBUILD` now declares a native musl x86_64/aarch64 package with helper runtime dependencies (`iproute2`, `nftables`, `openresolv`, `ca-certificates`, `libcap-setcap`, `openrc`), bundled `/bin/sh` pre-install/post-install/pre-deinstall scripts that create the service users/directories, apply helper file capabilities, stop/disable OpenRC services on removal, and install OpenRC scripts (no systemd units or desktop GUI), with vendored/offline cargo support; added `tests/e2e/alpine.sh` (blocked exit 77 when Docker is unavailable) and xtask packaging validation/tests.

- Linux runtime capability reporting and onboarding: the daemon exposes `connection.linux_helper`, `connection.linux_tools`, `connection.linux_init` and `connection.linux_dns` (plus runtime-derived `connection.tun` readiness and Linux profile/app-proxy capabilities), and the Permissions screen renders a localized Linux distribution setup panel with live cards and plain-language guidance for polkit prompts, systemd versus OpenRC/Alpine, DNS capture, local-proxy fallback, app-managed profiles and the absence of a GUI autostart toggle.

- Linux desktop bundles and launcher: Tauri config now includes `deb` and `rpm` Linux bundle targets using a shared `.desktop` template that registers the `x-scheme-handler/ordonnanz` MIME type, Network category, startup class and host executable; a matching static desktop entry is checked for repo-native distro packaging, runtime dependency/recommendation lists are declared for webkit2gtk/GTK and helper tools, existing icons are reused for hicolor sizes, and no autostart entry is installed by default. The macOS app bundle also embeds `Contents/MacOS/ordonnanzd` alongside the desktop host and
`Contents/MacOS/ordonnanz-helper`, so installing the desktop app provides its daemon and
privileged helper without a separate core install. Future Windows packaging must likewise
bundle the core daemon/helper service and signed Wintun dependency with the desktop
installer. The Linux `.deb` bundles the core CLI/daemon/server/MCP/helper binaries, systemd units and polkit policy with the core maintainer scripts and dependencies, so installing the desktop package provides its daemon, helper service and users without a separate core install; `tests/e2e/ubuntu-vm.sh --desktop --install` installs that self-contained package when the desktop is built. Linux bundle container build remains tooling-gated and honestly reported.

- Linux runtime-detected system proxy: the daemon supports system-proxy mode on GNOME (gsettings) and KDE Plasma (kioslaverc) sessions, verifies apply by readback, snapshots non-secret values to mode-0600 state under the daemon state directory, rolls back partial failures and restores on disable/crash recovery; other desktops/headless sessions report an explicit unsupported capability and continue using local-proxy mode. `connection.system_proxy` is now derived from runtime detection instead of compile-time OS.

- Linux system resolver integration: while a Linux tunnel is active the daemon configures the detected resolver manager (systemd-resolved per-link, openresolv entry, or a snapshot-backed plain `/etc/resolv.conf`) to use the captured gateway `10.0.0.1`, verifies readback, restores on disconnect and recovers stale state on the next start after a crash. Symlinked resolver files are refused, externally changed files are not clobbered, and a root-owned unwritable resolv.conf is left untouched with an explicit packet-capture-only result.

- Linux app-managed profile capability: the daemon reports `connection.linux_profile` only on
  Linux when a helper/TUN session is configured and at least one ordonnanz profile exists;
  otherwise the detail names the missing helper/profiles or the non-Linux platform. Profiles
  stay managed by ordonnanz, carry no credentials in capability details, and are not listed
  in GNOME/KDE NetworkManager VPN menus (ADR-0023 defers any NetworkManager plugin).

- Route decisions, domain snapshots and local/system-proxy flows now share the daemon flow
  ledger: TUN and proxy dialers report structured direct/proxy/reject decisions, matched rule
  and stage, and the domain captured at decision time; local-proxy flows carry their
  client-side attribution tuple, live byte deltas and close reason. Blocked attempts are
  terminal, excluded from active counts and kept as zero-byte recent flows with a rejection
  reason, and `/v1/status` plus `/v1/traffic` active counts now come from the ledger.

- Live TUN traffic accounting now streams incremental byte deltas while flows are open and
  reconciles only the remaining bytes at close, so `/v1/traffic` totals and rates move
  during long transfers without double counting. `TrafficCounters` keeps session bytes
  split by `direct`, `proxy`, `blocked` and `unknown` decisions, `/v1/connections`
  summary bytes use those same buckets, and active connection counts include ledger TUN
  flows instead of only local-proxy guard events.

- Daemon flow ledger: `GET /v1/connections` now returns active flows and a bounded recent
  history with outcome summaries (active/session counts and session bytes by direct, proxy,
  blocked, pending or unknown decision) and bounded per-app session usage. Public flow ids
  are assigned by the ledger so TUN and local-proxy observations cannot collide, and flow
  spans carry optional metadata for transport, endpoints, ingress, decision, attribution,
  app, domain, rule and stage. All new fields are additive and legacy payloads still parse.

- One-time persistent macOS TUN helper setup: installing ordonnanz (or clicking
  **Install TUN helper once** in Permissions, or the first TUN Connect) asks for
  administrator authorization once, installs the bundled helper to
  `/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper` with a per-user
  `/Library/LaunchDaemons/org.ordonnanz.tun-helper.<uid>.plist` LaunchDaemon, and starts it
  as root. The stable per-user socket is `/var/run/ordonnanz/helper-<uid>.sock`; later app
  launches, reconnects and reboots reuse the background helper without password prompts.
  The desktop only requests administrator authorization again when the bundled helper
  binary changes (an app update) or the installed helper is missing/outdated. Permissions
  adds the **Install TUN helper once** action and updated one-time setup copy.

- macOS TUN stability and diagnostics: the privileged helper polls the default route,
  reconciles the server permit route when the interface or gateway changes and keeps the
  fail-closed PF block when no route exists. The daemon monitors the tunnel flow task and
  route path, automatically tears down and reconnects the active profile after a network
  change or data-path failure with bounded backoff, waits for a default route to return
  while offline, and records `reconnect`, `network_offline`, `reconnected` and
  `reconnect_failed` logs/events with actionable hints. The Diagnostics screen now shows
  live connection findings, the last failure/reconnect reason and recent network events,
  and TUN errors include specific hints for helper authorization, DNS resolution, missing
  routes, firewall conflicts and unreachable servers.

### Fixed

- Selecting the Midnight or High contrast theme pack in desktop Appearance now also applies
  its native dark appearance mode, so the dark pack renders instead of falling back to the
  Daylight palette on a light system theme; Daylight and Frost apply light mode. The
  Appearance selector can still override to Light, Dark or System.
- macOS TUN now honors routing and bypass rules: the daemon passes its hot-swappable
  routing runtime into the TUN driver, and every TCP/UDP flow follows the runtime router
  decision — `direct` connects outside VLESS through the physical interface, `reject` fails
  closed, and other outbound tags use the active VLESS connector. A bounded reverse-DNS
  answer cache maps TUN destination IPs back to resolved hostnames so domain/geosite bypass
  rules match, direct sockets bind the physical interface via `IP_BOUND_IF`, and the macOS
  helper permits direct destinations through a persistent PF table
  (`ordonnanz_direct`) without reloading firewall rules per flow, while one interface-scoped
  physical default route handles direct sockets so normal TUN flows remain captured; helper
  permit/route probing runs off the async runtime via `spawn_blocking`. Per-flow smoltcp
  listeners are now scoped to their destination address and port, preventing a stale
  listener on a shared port (for example 443) from accepting another destination's SYN and
  dialing the wrong target, and direct TCP dials retry with bounded per-attempt timeouts on
  fresh source ports. This fixes intermittent first-flow TLS resets for direct bypass sites
  such as `my.medu.ir`. Bypass changes hot-swap the active runtime, and profile reloads
  preserve the bypass overlay and rule-set cache.
- macOS TUN reconnect after an internet change is now resilient: the helper deletes a
  stale host permit route before adding the new one (and removes it with the same gateway
  arguments), re-applies system DNS capture and flushes the DNS cache after a route change,
  while the daemon health monitor periodically probes the VPN server and reconnects after
  two consecutive failures even when the default route still looks unchanged. This removes
  the need to manually disconnect and reconnect after switching networks.
- Profiles without a configured DNS resolver (including imported share-link profiles) now
  get a tunneled default resolver (`udp://1.1.1.1:53`, tag `default-dns`); a profile with
  DNS servers but no `final` uses its first server as the default. This fixes DNS SERVFAIL
  and websites not opening while ping/IP connections still work. The macOS helper DNS
  forwarder now handles parallel UDP queries in separate threads with an 8-second upstream
  timeout, the daemon DNS upstream timeout is at least 5 seconds, and DNS query/test
  endpoints use worker-backed runtimes so they cannot hang the daemon.
- The macOS `utun` data plane now uses `AsyncFd` with one syscall per packet and a single
  4-byte family header per frame instead of `tokio::fs::File`. This fixes
  `netstack I/O error: Illegal seek` failures and prevents packet header splitting while
  the health monitor watches the flow loop.
- Privileged macOS `utun` helper launch now uses a root `launchctl submit` job
  instead of a background `nohup` shell command, and reports a redacted helper
  startup log in EAUTH errors when startup still fails. This keeps the helper from
  disappearing after the administrator authorization prompt.
- macOS PF server-permit rules now specify `proto { tcp udp }` so `pfctl` accepts
  the port-scoped pass rule, and the active main PF ruleset loads the `ordonnanz`
  anchor point while connected; teardown flushes the anchor and restarts from
  `/etc/pf.conf`. This fixes the server-permit rejection and makes the PF guard
  actually evaluate.
- In TUN modes the daemon now pins the resolved outbound server address for its
  local proxy and network tests, mirroring the TUN engine. Network tests no longer
  fail with `cannot resolve server <hostname>` while the tunnel owns system DNS.
- The resident macOS helper now resets its IPC snapshot counter for every new daemon
  connection, and the daemon rebases its snapshot and retries when a resident helper
  reports a stale snapshot. Reconnecting no longer fails with
  `helper refused OpenTun: StaleSnapshot`.
- The macOS server-permit route now goes through the physical default gateway
  instead of an on-link interface route, so outbound connections to remote VPN
  servers are not resolved by ARP and TCP/data-plane tests no longer time out.
- The desktop host replaces a running privileged helper when its bundled binary
  changes, using a helper fingerprint stamp, so updated helper fixes take effect
  on the next TUN connection.
- TUN mode on macOS now requests Local Network permission: the app bundle declares
  `NSLocalNetworkUsageDescription`, the desktop host triggers the first local-network
  access prompt, and the Permissions TUN card adds **Request Local Network access**
  and **Open Local Network settings** actions.
- The **Native macOS VPN profile (TUN)** setup tip/error is shown only when the
  native mode is selected in Connection or Settings, so users choosing TUN or
  system-proxy modes are not distracted by signing requirements.

### Added

- Privileged macOS `utun` TUN mode without a Network Extension profile: the desktop app
  embeds and signs `ordonnanz-helper`, starts it on first TUN use through the standard
  macOS administrator authorization prompt, and the root helper creates the `utun`
  interface, passes its descriptor to the daemon, assigns the tunnel address, permits only
  the outbound server through the physical interface, installs split default routes and
  the IPv6 blackhole, sets system DNS to a loopback forwarder, and restores routes, PF and
  DNS on disconnect or socket loss. The helper socket is owner-only and bound to the
  invoking uid; it stays resident idle after teardown so reconnect needs no repeated admin
  prompt. The daemon reports the macOS TUN helper capability, and Connection/Settings now
  enable TUN only, TUN + system proxy and TUN + local proxy when it is configured.

### Added

- One-click signing helper improvements on the Permissions native VPN card: the helper now
  auto-detects valid login-keychain identities and matching host/Network Extension
  provisioning profiles from the standard macOS profile folders, pre-fills them in its
  dialog, opens automatically when the local build lacks signing authorization, and offers
  **Sign & Relaunch automatically** when an identity and both profiles are found. It stages
  the signed app in the user's temp folder and falls back to the standard macOS
  administrator authorization prompt only when the app folder is not writable. Apple-issued
  provisioning profiles still come from the user's own developer account; the helper
  explains how to install them and never generates fake profiles. When profiles are
  missing, the signing dialog now shows the full step-by-step App ID, capability and
  profile instructions with buttons to open the Apple Developer Identifiers and Profiles
  pages, Xcode, the local profiles folder, and to refresh auto-detection.

### Changed

- Desktop widget now shows its selected icon in the **top-right corner** instead of using
  it as the background, with the dark palette background kept clean. Settings -> macOS
  widgets & controls adds a **Widget icon** selector with the workspace app icon, built-in
  macOS system symbols (Shield, Lock, Globe, Network, Bolt, Moon) and a widget-only
  **Custom image** option imported/resized into the widget container; the app, Dock and
  menu-bar icons cannot be replaced by the widget custom image. The macOS 26+ Control
  Center/menu-bar control uses the supported `bird.fill` SF Symbol matching the app logo
  instead of a shield. The system tray uses the same colored workspace artwork at high
  resolution as the Dock icon.

### Added

- In-app signing helper on the Permissions native VPN card: **Sign with my Apple
  credentials…** lists the user's own codesigning identities from the login keychain,
  lets them choose their own host and Network Extension provisioning profiles, signs a
  staged copy of the installed app with the committed entitlements and profiles, verifies
  it deeply, then swaps the app, restarts the daemon and reopens the signed build. Failure
  text is redacted and credentials are never stored or printed; the helper also supports
  `--sign-self` with operator environment variables.

### Changed

- Native macOS VPN profile (TUN) selection is now gated on a successful Network
  Extension setup in both Connection and Settings: the option stays disabled with a
  plain-language setup tip and actions until the host reports the extension activated,
  becomes selectable automatically after setup, and Connect and Save are blocked while
  setup is incomplete. Added a dedicated native-mode tip describing the macOS approval
  path.

### Added

- Native macOS VPN profiles (TUN) via an embedded signed Network Extension system extension
  (`org.ordonnanz.desktop.packet-tunnel.systemextension`): the Permissions page now offers
  automatic setup (system-extension activation request, approval polling, native mode
  selection, per-profile `NETunnelProviderManager` install and removal/deactivation);
  Settings adds the **Native macOS VPN profile (TUN)** connection mode gated by the new
  `connection.native_vpn` capability. Signed builds use the provider-hosted XPC endpoint
  (`group.org.ordonnanz.desktop.packet-tunnel`, daemon code-signing/path validation and
  `POST /v1/ne/attach`), while the explicit `ORDONNANZ_NE_SOCKET` Unix socket stays the local
  dev path. The Permissions page includes an **Open Network Extensions in System Settings**
  button (and opens the correct Login Items & Extensions > Network Extensions pane
  automatically when approval is needed), while Connection shows a setup-required tip with
  **Open Permissions** when the native mode is selected before setup completes and disables
  Connect until it is ready. Unsigned/ad-hoc builds show an explicit signed-build requirement
  instead of a fake activated state; the daemon validates native mode against the configured
  provider transport and keeps system-proxy mode available. Live signed
  activation/notarization remains operator-credential gated.
- Local macOS setup automation: `cargo xtask macos-setup` builds the frontend, daemon and
  Tauri app on any Mac, ad-hoc signs, verifies, backs up and installs it, and prints
  identity-free next steps without requiring any owner Developer ID. `--check` runs
  credential-free Rust/Swift/plist checks only; `--signed` uses the operator's own
  environment-supplied credentials (`APPLE_SIGNING_IDENTITY`, `APPLE_TEAM_ID`, optional
  provisioning profile paths) without printing or storing identity values; captured
  command errors redact identity, Team ID and personal home paths.
- Themed native scrollbars across the desktop app and panel: thumbs, hover/active states and
  tracks now derive from the active theme tokens (light, dark, every theme pack and RTL), sit
  on a transparent 10px gutter with a rounded pill thumb, hide native arrow buttons, and keep
  `color-scheme` in sync with the selected appearance; browsers without
  `::-webkit-scrollbar` use the standard `scrollbar-width`/`scrollbar-color` fallback.
- macOS widgets and Control Center controls are configurable from **Settings -> macOS widgets
  & controls**: choose the target profile (active/last used or a specific profile), turn
  interactive Connect/Disconnect actions on or off, show or hide the profile name on the
  widget, and set the widget refresh interval (5/15/30/60 minutes). The preferences are
  validated and persisted by the daemon under `settings.native_surfaces` (included in
  selective backups), propagated to the sandboxed WidgetKit extension through the bounded
  status snapshot, and applied by the host worker so widget/control actions connect the
  chosen profile. Older saved settings default to active/last profile, actions enabled,
  profile name shown and a 15-minute refresh.
- Test URL fields (Connection tests, Testing screen, Settings -> Testing defaults) now include
  a shared **Preset test URL** selector with common connectivity-check endpoints
  (Cloudflare 204 HTTP/HTTPS, Google 204 HTTP/HTTPS, Android connectivity 204 HTTP/HTTPS,
  Apple captive check, GNOME network check) while still allowing any custom URL. HTTPS URL
  tests are accepted and measure TCP reachability/latency through the active tunnel instead
  of reporting unsupported; all new test kinds are accepted by the daemon.
- Connection page quick tests with beginner explanations: a Connection tests panel offers
  URL / Ping, TCP download, TCP upload, UDP download, UDP upload and DNS test buttons, a
  test URL / UDP echo endpoint field, per-test plain-language descriptions, result details
  and a "New to network tests?" guide. The daemon adds test kinds `ping`, `tcp_download`,
  `tcp_upload`, `udp_download`, `udp_upload` and `dns`: https:// URL tests now report TCP
  reachability/latency instead of always unknown, TCP speed tests transfer bounded data
  through the active tunnel to built-in HTTP test endpoints (overridable via `url`), UDP
  speed tests measure echo throughput when given `udp://host:port`, and DNS tests resolve
  through the active profile's DNS pipeline. Testing screen supports all new kinds.
- Backup & restore now lets the user decide whether secret fields are included instead of
  forcing exclusion: Settings -> Backup & restore adds **Include secrets in backup** (off
  by default) with a plain-language warning that a plain backup with secrets is readable
  and that excluding secrets keeps current local secrets on restore. `POST /v1/settings/backup`
  accepts `include_secrets` and `SettingsBackup` records the flag; including secrets
  exports and restores subscription HWID/custom parameters (plain or encrypted), while
  excluding secrets leaves them out and restoring preserves current local secret values.
  Secrets are still never written to logs or events.
- Desktop background core option: `settings.window.keep_core_running_in_background`
  (Settings -> Keep core running in background, default off) paired with an app-managed
  core supervisor in `apps/ordonnanz-desktop/src/core.rs`. The Tauri host attaches to a
  running `ordonnanzd` or starts the bundled `ordonnanzd serve --socket ...`, records a
  mode-`0600` `core.pid` JSON file beside the control socket and verifies the process name
  before signaling it. On quit it leaves the managed core and active connection running
  when the option is enabled; otherwise it runs a safe close: it records an active/starting
  profile in a mode-`0600` `core.reconnect.json` beside the control socket, forces
  `POST /v1/down` so the macOS system-proxy snapshot is restored and the mixed listener
  closes, and sends SIGTERM so `ordonnanzd` tears down any remaining session, persists
  idle state and removes its socket. Reopening the app attaches to the running core and
  reads live status, traffic, logs, profiles, routing config and settings from it.
  Externally managed daemons are left untouched.
- Automatic reconnect across application reopen: Settings -> Window, tray and core adds
  **Reconnect automatically** (`settings.window.auto_reconnect`, default on). When the core
  was not kept in the background and the option is enabled, the host remembers the profile
  that was active at safe close and starts `POST /v1/up` for it after the next launch so
  the connection returns without manual steps; it also recovers a system-proxy session
  interrupted by a daemon restart. The panel explains in plain language that safe close
  restores the system proxy settings it changed and that disabling auto reconnect always
  starts disconnected; Settings reset restores the default on. `ordonnanzd` now handles
  SIGTERM/SIGINT by tearing down any remaining session, persisting idle state and removing
  the control socket.
- Traffic accounting is now split into per-connection session totals and permanent lifetime
  totals, persisted across daemon restarts and attributed to the active profile/config. The
  daemon keeps a UTC monthly ledger (`YYYY-MM`) with total uploaded/downloaded bytes and a
  per-profile breakdown exposed by `GET /v1/traffic/usage`; `GET /v1/traffic` includes
  session counters and `GET /v1/status` includes session plus lifetime totals. Connection
  shows session and lifetime traffic, Profiles shows lifetime traffic used per profile
  (Basic and Advanced), and Connections adds a Monthly usage panel with month selector,
  monthly totals and per-config breakdown table.
- Connection quick actions row under the Connection panel: Refresh status, Profiles, Traffic
  (Connections), Testing, Logs & events and Routing Core navigation shortcuts.
- Connection Traffic panel (Uploaded, Downloaded, Active duration, Runtime generation) is now
  always visible, including Basic UI mode, instead of being hidden with the advanced-only
  technical panels.
- Logs & Events Clear actions: each tab (Core & app, Routing, Events) has a confirmed
  Clear action that removes its retained daemon entries and persists the cleared state via
  `POST /v1/logs/clear`, `POST /v1/routing/logs/clear` and `POST /v1/events/clear`; the
  notice reports how many entries were cleared, and new activity keeps being recorded.
- System Monitoring screen under System (`GET /v1/system/monitoring`): exact storage
  footprint and locations for profiles, subscription profiles, rule-set cache, daemon state
  and subscription seed; per-config file sizes, paths and modification times; per-component
  CPU, resident/virtual memory, process state, uptime, executable path/size, Linux disk I/O
  counters and GPU metrics where measurable, with honest notes when the platform does not
  expose these counters. Polls every two seconds with manual refresh.
- Selective and encrypted Settings backups: `POST /v1/settings/backup` accepts section
  keys (appearance, locale, window, connection, testing, subscriptions, logging,
  integrations, updates) and an optional passphrase. Exported plain backups record included
  sections and restore only those sections, preserving current values for omitted sections.
  Encrypted backups use schema version 2 with ChaCha20-Poly1305 authenticated encryption and
  PBKDF2-HMAC-SHA256 (120000 iterations, random 16-byte salt, 12-byte nonce); passphrases are
  never stored, logged or echoed in errors. Restore accepts plain legacy schema 1 and
  encrypted schema 2 documents via `POST /v1/settings/restore`.
- Composite Connection modes with full user choice: `tun` (TUN only), `tun+system-proxy`
  (TUN + system proxy), `tun+local-proxy` (TUN + local mixed proxy), `system-proxy`
  (proxy only: local mixed proxy + OS proxy) and `local-proxy` (local mixed listener only,
  OS proxy and TUN untouched). Connection and Settings expose the mode selector with
  capability-aware disabled options and honest warnings; the daemon starts the tunnel only
  for TUN modes, the mixed listener only for proxy modes, and OS proxy settings only for
  OS-proxy modes. Active proxy-only mode changes apply live; changing TUN participation
  while connected fails closed with an actionable hint.
- Connection mode tips: selecting a composite or single-layer mode shows a contextual tip
  (conflict explanation for TUN + proxy combinations, manual listener guidance for local
  proxy and system changes note for system proxy) with a "Don't show this tip again"
  action persisted in desktop storage. Settings adds a Tips panel that restores all hidden
  tips for each page in one action (per page, not per tip).
- Profiles/Connection UX cleanup: profile group filtering, group creation, assignment and
  moving live only in Profiles (removed from Connection). Profiles rows support double-click
  edit and an explicit Edit profile action; `#profile-editor?profile=<name>` opens that
  profile in the editor. Added a persisted Basic/Advanced interface mode (local desktop
  storage, Settings -> Appearance): Basic keeps Connection/Profiles focused with
  double-click editing, while Advanced reveals technical metrics, paths, diagnostics,
  outbound column and export actions. Daemon state now remembers `last_profile` across
  disconnects and restarts; Connection and Profiles preselect it and `POST /v1/up` without a
  profile falls back to it.

### Added

- Routing System network flow graph: a site-blocker-style overview from Device/apps → capture
  layers (TUN, local mixed proxy, OS system proxy with bypass list) → Routing Core rules and
  bypass lists (direct/bypass, tunnel, reject with matcher tags such as
  `geosite`/`geoip`/`ip_cidr`) → outcome lanes (Direct/bypass, VLESS tunnel, Block/reject),
  plus a DNS path row and applied generation/profile/status. Uses the existing network map,
  status, proxy and persisted routing config APIs; long labels/rules wrap inside their graph
  boxes at every width.

### Fixed

- Connection tests no longer stay stuck at "Test is queued.": the shared test runner polls
  faster (200 ms), retries transient status-read failures and falls back to the job list,
  always stores the final terminal result, and the daemon wakes the test worker when a job
  finishes so queued jobs dispatch immediately.
- UDP download/upload tests now work without a custom endpoint: by default they send
  padded STUN binding probes through the active VLESS UDP association to
  `stun.l.google.com:19302` and report upload or round-trip rate; a custom
  `udp://host:port` echo server is still supported. DNS tests fall back to a tunneled
  public resolver (`1.1.1.1:53`) when the active profile has no resolver rule/final
  configured, instead of failing with "no resolver rule matched and no final resolver is
  configured". Connection tests add a **Test all** action that runs URL/Ping, TCP
  download/upload, UDP download/upload and DNS sequentially and continues running across
  screen navigation via an app-level runner.
- Route tester no longer lets a long Outbound/config name overflow into the Matched rule
  field: Outbound is rendered as a constrained truncated value with the full name available
  in its tooltip, while Matched rule separately shows the rule index or `final`.
- Connection Traffic now shows live **Open connections** (`active / limit`) from the local
  proxy; Settings adds a **Connection limits** section with a configurable
  `connection.max_connections` (1..=4096, default 384) and a beginner explanation of how it
  affects the VPN connection. The daemon enforces the configured cap on the local mixed proxy
  and restarts it when the limit changes.
- Settings section navigation now uses tab-style action buttons at the top of Settings
  instead of a sidebar; Profiles groups moved from a sidebar to a **Groups** action button
  that opens a groups dialog with filtering, counts and new-group creation.
- Truncated-text tooltips now require a 350 ms hover-intent delay, so moving the pointer
  across text no longer flashes tooltips; resting on the text still opens the tooltip and the
  1-second leave grace / tooltip-hover behavior remains.
- Status indicators (idle, active, updated, running, saved, supported, etc.) are now styled
  as non-interactive state readouts — uppercase tracked label with a tone dot, no border,
  pill background or raised surface — so they are clearly distinct from buttons in panel
  actions and tables. Category/severity badges keep their compact tag styling.
- System Monitoring no longer shows inflated virtual memory figures (hundreds of GiB) on
  macOS: the OS virtual size includes large reserved address-space guard mappings, so macOS
  reports virtual memory as unavailable ("—") with an explanatory collector/process note
  instead of presenting reserved address space as memory usage. Platforms where the value is
  meaningful (such as Linux) continue to show it in bytes.
- Live traffic now updates while a connection is in use: the local mixed proxy reports chunk
  byte deltas as data moves in both directions and the TUN/Network Extension flow observer
  reports closed-flow bytes to shared cumulative counters, so `GET /v1/status`,
  `GET /v1/traffic`, streamed traffic samples, metrics and persisted daemon state reflect
  real Uploaded/Downloaded totals instead of staying at 0 B. Connection Active duration now
  ticks from a local one-second clock while active (independent of status request timing),
  and Runtime generation continues to show the live runtime generation.
- Large-window Settings layout no longer leaves empty holes under shorter cards: the panel
  area now flows as a balanced multi-column layout with `break-inside: avoid`, so lower cards
  move up to fill available vertical space at desktop widths and collapse cleanly to one
  column on narrow screens.
- Success/status notices now show a visible 5-second countdown timer and progress bar, then
  clear themselves automatically across all screens (settings saved, backup restored,
  refreshes, routing changes, connection/mode notices, etc.); errors stay persistent.
- Testing form inputs now align on the same row even when only one field has a hint below it
  (the Test URL hint no longer lifts that input relative to the select and timeout fields).
- Tooltips stay open for a 1-second grace period after leaving the trigger, remain open
  while the pointer is over the tooltip itself, and fade out when the pointer leaves it.
- Routing Core now restores the persisted applied configuration on app/daemon reopen through
  `GET /v1/routing/config` instead of resetting to an empty editor; the current session draft
  is retained while navigating between screens. Long rule summaries (for example the full
  `ip_cidr=...` list) wrap inside their panel instead of being truncated or overflowing, and
  Connection mode tips wrap their full text.

### Changed

- Desktop webview memory/CPU fixes: `ThemeProvider` setters are stable `useCallback`
  functions so the App settings effect no longer re-fetches on every render (the
  tauri://localhost high-CPU/high-RAM loop), App status polling only replaces header state
  when displayed fields change, periodic polling pauses while the document is hidden,
  unchanged log/proxy/traffic snapshots keep their previous state, inactive `Tabs` panels
  are lazy by default (Settings keeps hidden panels mounted), and Logs & events render at
  most the newest 250 matching rows per table with a note while Export JSON keeps the full
  list. Monitoring now shows **Core uptime** and **App uptime** separately with a
  plain-language note that the background core can outlive the desktop app, plus per-row
  Process uptime.
- Desktop Profiles now keeps profile editing and subscription management in one place:
  double-clicking a profile or pressing **Edit profile** opens an in-page modal instead of a
  separate Profile editor screen, with a **Normal** mode that renders protocol-aware fields,
  plain-language explanations and selectable options (protocol, TLS/REALITY, transport,
  routing/log basics) and an **Advanced JSON** mode backed by the JSONC editor; credential
  fields such as UUID include an eye toggle to reveal or hide the value, and Close, Save,
  Format, Check, Discard and export/import actions live in the modal footer. Clicking the dark
  backdrop outside a dialog closes it, while unsaved profile edits still ask before discarding.
  The Basic /
  Advanced interface setting picks the default editor mode. The standalone Subscriptions
  screen is gone; subscription cards and the add/update/cancel/delete form live in a
  **Subscriptions** tab on Profiles, and profile lists refresh after subscription changes.
  `#profile-editor` and `#subscriptions` URLs open Profiles for compatibility.
- Settings is now tab-based: the section buttons are replaced by an accessible tablist
  (Appearance, Window, tray and core, Language, Connection, Connection limits, Testing
  defaults, Subscriptions, Logging, Integrations, Backup & restore, Tips) with **Appearance
  active by default**, clicking a tab shows only that section's settings panel underneath,
  and the shared `Tabs` component keeps inactive panels mounted with `hidden` so
  `aria-controls`/`role="tabpanel"` targets stay valid. The Save/Reset toolbar and
  unsaved draft edits remain available across tab switches; the previous scroll buttons
  and all-panels multi-column grid were removed.
- Settings now groups **Close to tray**, **Start minimized to tray** and **Keep core running
  in background** in a dedicated **Window, tray and core** panel (previously tucked inside
  the Language panel) with plain-language hints and a note explaining that the core
  (`ordonnanzd`) is a separate background process, what enabling the option does on quit
  and reopen, that Save applies the choice next quit, and that a system-service core stays
  under that service's control. The backup section label is now `Window, tray and core`.
- Local mixed proxy memory is bounded: concurrent client flows are capped at 384 (excess
  connections are closed and a routing-log warning is recorded) and each proxied direction
  copies in 4 KiB chunks. Release `ordonnanzd` measured 8 MB RSS idle, 9 MB connected and
  **11 MB RSS / 4.0 MB physical footprint with 150 fresh concurrent connections** (still
  11 MB after 8 KiB and 64 KiB echoes on all flows; 150 x 64 KiB echo in 0.11 s), plateauing
  at 11 MB across repeated 150-flow open/close batches, well under the 15 MB target and the
  earlier 384-flow batches stayed around 16-18 MB.
- Desktop form controls now share one height formula across text, number and select inputs
  (`calc(1.5em + padding + border)` with explicit line-height and no select-specific
  vertical padding), including Settings font size vs font family; textareas keep their
  multi-line size.
- Desktop appearance now follows the operating system light/dark preference by default
  (`appearance = system`): token selectors scope each pack's palette to its native
  `data-theme`, and App applies daemon appearance/locale settings at startup. Appearance
  can still override to Light or Dark or return to System.
- Desktop text truncation and custom tooltips: added shared `TruncatedText` with a default
  grapheme-aware 64-character limit (configurable per field), CSS ellipsis when space is
  narrower, full accessible text and a custom fixed portal `role="tooltip"` shown on hover or
  keyboard focus, clamped to the viewport and closed by mouse leave/Escape. Applied across
  panel titles/descriptions, badges, key/value metrics, field hints, errors, notices, table
  cells, profile paths/errors, permissions/diagnostics text and the live core-status profile;
  removed the native status `title` tooltip.
- Desktop branding: the sidebar, About page, app/window icons and tray icon now use
  `examples/ordonnanz-logo-icon.png`; the default gold accent tokens are aligned to the
  logo's `#F0B000` gold while keeping the existing navy/gold theme packs and contrast tests.
- Desktop responsive polish: metric grids render stacked label/value tiles instead of
  one-character columns, data tables keep usable minimum widths inside horizontal scroll
  wrappers, and panel headers, dialogs, error banners, switches and subscription cards wrap
  cleanly down to the 360 px window minimum.
- Project instructions and operator documentation refreshed: `AGENTS.md` and `README.md`
  map the current apps, UI, bindings, editor clients, LSP features, session authentication,
  TLS boundary and oracle-gated status; the book pages update the current implementation
  state, share-link input schemes and daemon runtime/subscription wiring.

### Fixed

- Routing Core bypass apply now changes real traffic: applying a bypass list caches the
  downloaded rule-sets, persists the merged route overlay, reloads the active runtime router
  immediately when connected (or applies the overlay on the next connection), compiles
  compact `geosite`/`geoip` rules through the cached rule-set catalog, and makes the
  system-proxy mixed listener honor `direct`/`reject` route decisions instead of tunneling
  every target. Routing Core also reserves stable feedback and progress areas so job status
  and completion messages no longer shift the page.
- Logs & Events no longer fails with `EPROTOCOL: invalid daemon JSON: trailing characters
  at line 2 column 1`: the screen now uses the typed `daemon_logs`/`daemon_events` bridge
  commands, which parse the daemon's NDJSON line by line instead of parsing the whole
  response as one JSON document.
- Default local proxy port changed from `2080` to `2090` in
  `ConnectionSettings::default()` and settings test fixtures so new installations avoid the
  common 2080 conflict with other clients; saved settings keep their stored port until
  changed or reset.
- Desktop release bundling: the installed macOS app now embeds the production frontend
  assets through `cargo tauri build --bundles app`; a direct `cargo build --release` did
  not enable Tauri's production protocol and loaded the dev URL, leaving the window white.
  The release install path is documented in the desktop pages and verified against the
  embedded asset bundle.
- Subscription feeds now accept the common base64- or plain-text lists of `vless://`,
  `trojan://`, `ss://`, `vmess://` and `hysteria2://` share links as well as the JSON
  profile document and JSON arrays. Each subscription automatically owns a profile group
  named after it, materializes share-link configs under the owner-only daemon state so
  Connection can start them, and lists those profiles with diagnostics when the build cannot
  run them. Adding a subscription in the desktop app fetches it immediately and reports the
  loaded profiles or the redacted error. Connection now exposes group filtering, creation,
  and selected-profile group assignment.
- macOS 26+ app icon: regenerated the app icon set from
  `examples/ordonnanz-workspace-icon.png` (the rounded-square golden-bird workspace icon),
  so macOS Dock/Finder shows that artwork directly without a second gray plate while
  keeping strict `codesign --verify` valid and avoiding FinderInfo custom-icon data.
- Desktop connect no longer times out or freezes other screens: `POST /v1/up` with
  `wait: false` validates the profile synchronously, returns `starting` and completes
  activation in the background; macOS `networksetup` proxy snapshot/apply/restore targets
  the active default-route service (falling back to all enabled services when no route is
  available) with bounded parallel endpoint workers, and runs outside the daemon state
  lock; `down` records `stopping` while restoring outside the lock. A persisted active
  system-proxy session after a daemon restart fails closed to `error` and clears only stale
  proxy endpoints pointing at the configured local port. The shell header shows the live
  core state, active profile and generation on every screen; Connection polls 750 ms during
  transitions.
- Profile editor selects the daemon's active/first profile instead of hardcoding `work`,
  shows an empty state with an Open Profiles action when none exist, and exposes retryable
  load errors without stale profile requests.
- DNS screen is responsive at every width: auto-fit two-panel layout and query/catalog forms,
  wrapping address cells, and horizontal scrolling only for the wide resolver catalog table.
- Desktop daemon discovery now resolves the same default control socket as `ordonnanzd
  serve` when `XDG_RUNTIME_DIR` is unset (macOS GUI launches), reports an actionable hint
  when the daemon is unavailable, polls the real daemon state in the shell badge, and offers
  a retry that reloads readiness instead of trying to connect. The static Permissions and
  Diagnostics pages are replaced by live capability/proxy readiness and an About view.

### Added

- Routing logs: the daemon now records a dedicated bounded routing log stream while a
  profile is connected, capturing router session start/stop lines, local mixed proxy inbound
  connections, active VLESS outbound dial results and failures, flow-loop inbound/outbound
  lifecycle and close errors, and DNS exchanges/blocked policy decisions. Entries are
  redacted, carry a level and category, never include payload bytes or credentials, are
  exposed via `GET /v1/routing/logs?since=` (NDJSON) and the desktop `daemon_routing_logs`
  bridge command, and are persisted with daemon state. The desktop Logs screen now separates
  "Core & app" logs from a new "Routing" tab with category/level/search/hide filters and JSON
  export; event logs are unchanged.
- Routing System (desktop Network nav): `GET /v1/network/map` collects a read-only live map
  of OS interfaces/addresses, IPv4/IPv6 routing tables and default routes, DNS servers/search
  domains and system proxy state with honest collector notes. Collectors/parsers cover macOS
  (`ifconfig`, `netstat`, `scutil`, `networksetup`), Linux (`ip -j`, `/etc/resolv.conf`,
  proxy environment) and Windows PowerShell NetTCPIP/Internet Settings JSON. The new Routing
  System screen renders the complete map with responsive tables, interface cards, DNS/proxy
  panels, notes and refresh.
- Routing Core bypass lists: `GET /v1/routing/bypass/catalog` exposes built-in Bypass
  Iran/China/Russia presets; `POST /v1/routing/bypass` downloads and parses encoded
  route/remote-route links, profile JSON/rule arrays or HTTP(S) URLs, resolves
  `geosite-*`/`geoip-*` names through a remote `srslist.h` mirror map (with built-in
  fallbacks), downloads `.srs`/source-JSON rule-sets and merges compact `geosite`/`geoip`
  plus private-CIDR/domain route rules into the configuration. DNS-hijack/sniff rules are
  skipped; unsupported rule conditions fail closed with a named reason.
  `POST /v1/routing/bypass/jobs` and `GET /v1/routing/bypass/jobs/{id}` run the
  download/validation/apply as a background job with live stage/progress, downloaded file
  count and byte totals; Routing Core renders a progress bar, stage label and message while
  polling, and stops cleanly on completion or error.
- VLESS Vision outbound flow: `VlessOutboundConfig.flow = xtls-rprx-vision` now maps on
  raw TCP profiles, advertises the flow in the VLESS request addons, wraps the stream in
  `VisionWriter`/`VisionDecoder` framing, and is accepted by share-link import without a
  loss report. Vision with XHTTP or UDP associations fails closed; live reference interop
  remains gated on the pinned oracle manifest. Subscription profiles whose links use Vision
  (such as the observed NotionWave feed) now load as runnable raw-TCP profiles.
- LSP editor features: incremental UTF-16 text sync, push and pull diagnostics
  (`textDocument/diagnostic`), nested `textDocument/documentSymbol` outlines and full
  `textDocument/semanticTokens/full` with the property/string/number/keyword/comment
  legend; capabilities, Unicode range/feature unit tests and framed JSON-RPC session tests
  cover the upgrade, with editor docs updated.
- Bounded flow spans and EventLog mirroring (ADR-0020): `FlowObserver` lifecycle hooks in
  TCP/UDP terminators, daemon `SpanStore` (512 completed, transport-namespaced ids,
  target/dial/close/bytes only, no payloads), `GET /v1/spans` and `/v1/stream/spans`
  endpoints with client methods, Linux helper and macOS NE flow-loop wiring; `Event::Daemon`
  schema variant plus `daemon_events` counter and synchronous mirroring of daemon
  `push_event` into persisted `EventLog` alongside the wire-compatible `/v1/events` feed.
- Server named outbounds and egress enforcement (ADR-0019): routing policies accept named
  `direct` outbounds with optional fixed source/interface/mark, reserve `direct`, reject
  unknown rule/balancer references and validate interface names; `serve` shares a
  hot-reloadable `OutboundRegistry` with every inbound via the routing hook; `DirectDialer`
  merges fixed and per-flow `Egress` values, and transport dialing applies source bind,
  interface (`SO_BINDTODEVICE` Linux, `IP_BOUND_IF`/`IPV6_BOUND_IF` macOS) and Linux
  `SO_MARK` together, failing closed on unsupported OS options or missing privilege.
- IPv6 TCP termination in `TcpTerminator`: configurable `local_ipv6`/`local_prefix_v6`
  with default-route AnyIP handling, IPv6 handshake/half-close/accounting test and prefix
  validation, so native macOS and Linux TUN paths terminate direct IPv6 streams alongside
  IPv4. IPv4/IPv6 fragmentation, IPv6 extension headers and multi-queue batching remain
  open.
- Userspace UDP relay for the client TUN (ADR-0018): IPv4/IPv6 UDP parsing, one bounded
  `connect_vless_udp` association per five-tuple with split concurrent writer/reader halves,
  bounded channels/reply queue, least-recently-seen eviction, idle expiry, checksummed IPv4
  and IPv6 replies and fail-closed unsupported dialers; wired into `run_flow_loop` so Linux
  TUN and macOS Network Extension paths carry general UDP (QUIC, gaming, arbitrary DNS).
- Native macOS Network Extension bridge: shared `ordonnanz_platform::ne_ipc` codec,
  daemon `serve --ne-socket` IPC/data-plane server (single active session, owner-only socket,
  non-socket path refusal, Start/Ack resolved-server handshake, outbound pinning for the
  provider excluded route, TCP terminator and IPv4 DNS interception, control-API shutdown),
  Swift provider Start/Ack packet lifecycle with fail-closed settings/IPC handling,
  `OrdonnanzTunnelManager` compiled into the Tauri host through a static Swift C bridge
  selected by `ORDONNANZ_NE_SOCKET`, plus platform/daemon integration tests and docs.
- Desktop security review and threat model update (UI-38): assets/boundaries/threat table,
  residual risks, and security regression tests for capability/CSP, bridge allowlist,
  deep-link confirmation, secret-free fixtures, bounded NE IPC and signed updates.
- Desktop accessibility and design validation pass (UI-37): static component checks for
  accessible names, labeled fields, landmarks/live regions, focus/reduced-motion/logical
  RTL CSS, touch targets, contrast token evidence and documented validation limitations.
- Desktop test harness and end-to-end smoke (UI-36): shared fixtures/provider render helper,
  all-screen workflow harness test, `test:all` script, headless binary smoke integration test
  and capability/CSP/bundle invariants.
- Desktop packaging and auto-update validation (UI-35): Tauri app/dmg bundle metadata, signed
  update manifest validation with pinned Ed25519 key/SHA-256/HTTPS/semver checks, artifact
  verification, host command and tests; actual updater download/install documented as
  pending release signing/plugin wiring.
- macOS signing/notarization/distribution documentation and validation (UI-34): signing
  manifest, Developer ID ExportOptions template, notarization/stapling pipeline, credential
  handling rules and tests; live signing/notarized smoke documented as blocked without
  certificates/provisioning.
- macOS Network Extension skeleton and IPC (UI-32/UI-33): `NEPacketTunnelProvider` Swift
  provider, Info.plist/entitlements, bounded framed IPC codec with Unix-socket session smoke,
  bidirectional packetFlow read/write wiring and Swift typecheck; live signed smoke documented
  as blocked on signing identity/provisioning.
- Desktop internationalization/RTL foundation (UI-17): English/Persian translator,
  direction resolver/provider applying lang/dir, locale number/byte/duration formatters,
  LTR technical-value helper, RTL CSS and tests.
- Desktop tray/menu-bar lifecycle (UI-18): Tauri tray icon and allowlisted menu actions,
  close-to-tray interception, start-minimized behavior, typed `set_window_behavior`/
  `hide_to_tray` commands, validation and lifecycle tests.
- Deep links and QR share/import (UI-19): allowlisted `ordonnanz://` parser in Rust host
  and UI with confirmation requirements, local SVG QR rendering, share panel, QR image
  decode/paste fallback and generic validated `/v1/` daemon bridge forwarding.
- Desktop Settings screen (UI-20): full typed settings editor grouped into sections with
  capability-gated unsupported options, runtime appearance/locale application, dirty/save
  state, reset confirmation, backup export/restore validation, Persian RTL support and tests.
- Desktop Profiles screen/groups (UI-21), profile editor/import-export UX (UI-22) and JSONC
  editor (UI-23): profile group list/counts, gated table/detail actions, share-link/config
  import with losses/diagnostics, export QR/config, atomic daemon profile update/format
  endpoints, dirty-edit guard, line-numbered JSONC editor with diagnostics rail and tests.
- Desktop Subscriptions screen (UI-24): subscription cards with status/errors/profile IDs,
  interval/filter summaries, update/cancel/delete confirmation and add form with private
  destination toggle, plus tests.
- Desktop Connection screen (UI-25): connection phase/headline model, profile selection,
  connect/disconnect + system-proxy disconnect confirmation, live traffic/mode/proxy cards,
  capability readiness and error/onboarding states with tests.
- Desktop Logs & events screen (UI-26): polling, level/search/hide filters, follow/pause,
  semantic log/event tables, JSON export and tests.
- Desktop Connections & traffic screen (UI-27): live snapshot polling, rate computation,
  flow table/filter, pause/stale states, empty states and tests.
- Desktop profile testing screen (UI-28): queued test form, polling job table, cancel,
  result cards, service check statuses, unknown-state handling and tests.
- Desktop routing profiles editor (UI-29): JSONC routing editor, rule/final/outbound summary,
  validation diagnostics, apply confirmation and tests.
- Desktop route lookup/rule tester (UI-30): query form, trace decision card, evaluated rule
  table, counters, error/empty states and tests.
- Desktop DNS profiles/resolver catalog screen (UI-31): active pipeline status/cache flush,
  DNS query form/results, catalog filters/rows with honest empty state and tests.
- Desktop client foundation: documented Tauri 2 + React 19 desktop specification and ADR-0016,
  named theme packs (Daylight, Midnight, Frost, High contrast) with runtime appearance/accent/
  density/transparency tokens and WCAG AA/3:1 contrast fixtures, a least-privilege Tauri host
  scaffold, and a typed bridge to the daemon `/v1` control socket with structured errors,
  timeout/cancellation, redaction and a shared Rust/TypeScript contract fixture.
- Daemon profile API: profile groups (list/create/assign), share-link and JSONC import with
  loss reports and diagnostics, JSONC check, and profile export as share link or config,
  with integration coverage against the served daemon.
- Daemon subscription API and scheduler: add/list/update/delete subscriptions, filters
  (include/exclude globs and protocol allowlists), ETag/304 reconciliation, cancellation,
  bounded/private-network-safe HTTPS fetching via pinned reqwest/rustls-ring (ADR-0017),
  redacted errors and no URL leakage in lists, logs or events, with integration tests.
- Daemon typed settings persistence: versioned settings document covering appearance,
  locale/RTL, window/tray, connection, testing, subscriptions, logging and integrations,
  validated updates, reset, secret-excluding backup/restore, capability flags, persistence
  across daemon restarts and integration coverage.
- Daemon live monitoring and network tests: NDJSON status/logs/events/traffic/connections
  streams with bounded intervals and limits, snapshot traffic/connections endpoints, and
  queued/cancellable network test jobs (`url`/`latency`/`exit_ip`/`speed`/`services`/`compound`)
  with bounded concurrency, VLESS-tunneled HTTP/STUN execution where supported, honest
  `unknown` results for unsupported transports, and integration tests.
- Daemon route/DNS operations: full route trace API, DNS query through the active runtime
  pipeline with VLESS upstream, real pipeline cache counts/flush and integration tests.
- Daemon tunnel lifecycle in `serve`: optional `--helper-socket`/probe flags drive the
  Linux helper/TUN/resolver/probe session on `up`, hold it until `down`, fail closed with
  `ETUNNEL` and teardown on invariant failure, never auto-recover active tunnels, and cover
  the unavailable-helper path in integration tests.
- Daemon local mixed HTTP/SOCKS5 inbound for system-proxy mode: starts/stops with the active
  runtime and settings changes, routes TCP through the VLESS outbound, exposes `/v1/proxy`,
  and is covered by unit and served-daemon integration tests.
- macOS OS system-proxy integration: `MacosSystemProxy` snapshots each `networksetup`
  service, applies HTTP/HTTPS/SOCKS proxies to the local mixed inbound with transactional
  rollback, restores the snapshot on stop, and is wired into daemon system-proxy mode with
  a `--no-os-proxy` opt-out; command-shape and rollback tests added.
- Desktop component kit and theme runtime foundation: accessible primitive components with
  token-based/RTl-safe styles and tests, plus a ThemeProvider resolving packs, appearance,
  accent, density, motion, transparency, font size/family and system dark-mode preference.
- Desktop app shell: responsive sidebar/drawer navigation grouped by Connection/Traffic/
  Network/System, hash-route resolution, skip link, landmarks, active-page ARIA state and
  RTL-aware CSS with component tests.
- Desktop theme runtime: daemon appearance mapping/round-trip, system appearance resolution,
  root attribute/CSS variable applicator, persisted preferences, Frost transparency with
  reduced-transparency and opaque fallback, reduced-motion and high-contrast runtime CSS.

- End-to-end VLESS/REALITY/XHTTP profile connectivity (goal `connect-reality-xhttp`):
  XHTTP stream-one over HTTP/2 under REALITY, tunneled DNS resolver upstream over VLESS UDP
  (with `--probe-dns` fallback for imported share-link profiles), VLESS response headers
  read lazily, pinned server endpoint for daemon dial/permit, nonblocking AsyncFd TUN I/O
  (`LinuxTun`), root URL path support in `vless://` import, and line-delimited echo canary
  compatibility; verified live in a privileged Linux container (import/check/explain,
  `ordonnanzd up` exit 0 with DNS 1.1.1.1, STUN egress, 1400-byte canary, all leak
  invariants passing and clean teardown) and against the pinned Xray 26.11.9 oracle;
  accepted structural ClientHello parity documented in ADR-0015 and
  `docs/goals/connect-reality-xhttp.md`.

- Cargo workspace with every crate and app from the repository layout, shared package
  metadata and workspace lints.
- Pinned toolchain (1.98.0, MSRV 1.85) and a lint policy that rejects `unwrap`, `expect`
  and undocumented `unsafe` outside tests.
- `cargo xtask` with `check`, `schema`, `openapi`, `tokens`, `bindings`, `conformance` and
  `release --dry-run`, plus dependency-direction and environment-read enforcement.
- Typed configuration model, semantic validation with stable `ORD` diagnostic codes, and a
  generated JSON Schema 2020-12 artifact.
- Lossless JSONC parser: comments, block comments, trailing commas, duplicate-key detection
  and a byte span for every node, with comments carried as trivia.
- Diagnostics carry a span, a `line:column` position, an explanation, a documentation link
  and machine-applicable repairs; the syntax codes ship both fixes.
- Schema-layer checks: unknown keys are reported as warnings with a one-edit suggestion,
  typed mismatches report the exact field, and detour cycles are refused.
- `ordonnanz check` with human, JSON and SARIF 2.1.0 reports and exit codes 0/1/2.
- `ordonnanz fmt`: canonical layout that keeps every comment and blank-line grouping, with
  `--check` and `--write`.
- `ordonnanz migrate`: forward-only migrations applied as span edits, so comments and
  unknown fields survive; `--check` reports whether a migration is needed.
- Three shipped templates (`bypass`, `full-tunnel`, `server`), each validated by the fixture
  corpus and printable with `ordonnanz template`.
- Language server: `ordonnanz lsp` speaks LSP over stdio, publishing diagnostics on open and
  change with exact UTF-16 ranges, stable codes and documentation links.
- End-to-end LSP test that starts the real binary and reads the diagnostics an editor would
  show.
- OpenAPI 3.1 document generated from the control API skeleton, and design tokens generated
  into CSS from one JSON source.
- Supply-chain policy (`deny.toml`), CI matrix including musl and Android targets, and a
  network-namespace smoke script.
- Documentation skeleton: README, AGENTS.md, SECURITY.md, AGPL licence, mdBook, and five
  architecture decision records.

### Added

- Crypto primitives behind one API in `ordonnanz-core::crypto`: AES-128/256-GCM,
  ChaCha20-Poly1305, XChaCha20-Poly1305, SHA-224/256/512, BLAKE2s/2b, BLAKE3 and
  HKDF-SHA256, with NIST, FIPS, RFC 5869 and RFC 8439 vectors as the gate.
- `Secret`: zeroizing key material that redacts itself in `Debug` and compares in constant
  time; AEAD keys never print.
- ADR-0006 records why the provider is RustCrypto and not a C-backed library.

### Changed

- MSRV raised from 1.85 to 1.87: the fix for RUSTSEC-2026-0385 in the crypto dependency
  chain requires it, and shipping the advisory was not an option.

### Added

- WireGuard through `ordonnanz-protocols`: initiation, response, cookie and transport
  message layouts, the `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake for both roles,
  MAC1, optional pre-shared key, a 2048-counter replay window and keepalives.
- Low-order X25519 points are refused instead of deriving a session anyone can decrypt.

### Added

- Shadowsocks 2022 TCP and UDP behind `ordonnanz-protocols::ss2022`:
  `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` and
  `2022-blake3-chacha20-poly1305`, BLAKE3 session subkeys, 96-bit little-endian nonces,
  chunked request and response streams with padding, and AES-encrypted UDP separate headers.
- SOCKS5 address codec shared by Shadowsocks 2022 and the protocols that follow.

### Added

- TCP transport: dial with a connect timeout and `TCP_NODELAY`, and a listener helper.
- Trojan over any byte stream: SHA-224 password credential, CONNECT and UDP associate,
  CRLF framing, constant-time credential comparison and a fallback outcome that returns the
  bytes already read so a real web server can answer a non-Trojan client.
- ADR-0007 records why TLS is deferred until its provider cross-compiles, and what unblocks
  it.

### Added

- Client engine seams: a `TunDevice` trait with an in-memory `MockTun` pair, a bounded
  5-tuple `FlowTable` with stable ids and FIFO eviction, and a sharded `UdpNat` with idle
  expiry and per-shard capacity.
- Churn tests: 10 000 flows stay inside a 100-entry table, and the eviction queue compacts
  itself instead of growing without bound.

### Added

- Deterministic mutation suites (20 000 cases per parser suite) for the JSONC checker and
  every protocol decoder, plus coverage-guided `cargo fuzz` targets in `fuzz/` for the
  nightly job.
- Versioned helper protocol in `ordonnanz-ipc`: snapshot-tagged requests, stale-apply
  refusal, an unknown-version refusal and a 64 KiB message ceiling.

### Added

- CL-04 stream splice: one TCP flow is carried between two byte streams with exact
  per-direction byte counts, a completed-flow record and half-close that stays a write
  shutdown instead of an abortive close.

### Added

- Fail-closed platform seam: `bring_up` installs the drop rule before any route change,
  teardown keeps it and removes the server permit last; a `MockPlatform` records the order
  so the ordering is a test, not a comment.
- The fourteen leak invariants (LI-1…LI-14) evaluated against a platform snapshot with
  three-valued outcomes; any failure blocks the connection, DNS capture and egress mismatch
  escalate, and an inconclusive probe never reads as a pass.

### Added

- Linux TUN device (`ordonnanz-platform::linux::tun`): creates `/dev/net/tun` with
  `IFF_TUN | IFF_NO_PI`, sets the MTU, brings the interface up and reads/writes whole IP
  packets; the interface disappears when the descriptor drops.
- `tests/e2e/docker-linux.sh` and `Dockerfile.linux` so Linux-only checks (namespace smoke,
  privileged TUN test) run from macOS or Windows.

### Added

- Linux route and firewall application: address assignment, default routes with a metric
  (so the host's own default survives), an nftables guard table, and read-back helpers —
  all invoked from `LinuxNetwork` with the tool's own error text, and proved in the
  privileged container.
- ADR-0008 records why the helper uses `ip` and `nft` rather than raw netlink for v1.

### Added

- `ordonnanz-helper`: a privileged Unix-socket server that speaks the versioned IPC
  envelope. It creates the TUN device, applies and reconciles routes, installs the
  nftables guard table, records DNS capture, refuses a stale snapshot, and removes
  everything on shutdown.
- An end-to-end test that runs the real helper in the privileged container: TUN, route,
  reconcile, ruleset, capture, stale refusal and teardown are all verified against `ip` and
  `nft`.

### Added

- Descriptor passing: the helper attaches the TUN descriptor to the `Tun` reply with
  `SCM_RIGHTS`, and `helper_client::request` receives it as an owned descriptor. The core
  wraps it with `LinuxTun::from_fd` and reads packets without any privilege of its own.

### Added

- `ordonnanzd up`: connects to the helper, receives the TUN descriptor, installs split
  default routes and the guard table, enables DNS capture, evaluates the leak invariants,
  and refuses to report connected while any of them fails — exiting 3 with the failing
  codes named and everything torn down.
- A container end-to-end test that runs helper and daemon together and asserts the
  fail-closed exit, the named invariants, the helper shutdown and the clean routing table.

### Added

- The guard ruleset now has a real base chain: `hook output priority 0; policy drop`, with
  loopback, the tunnel interface, marked transport traffic and the single server permit
  allowed. LI-6, LI-7 and LI-8 pass on evidence instead of assertion; only the missing
  transport (LI-5) and proxy override (LI-12) still fail.
- The daemon tears down on every error path, so a failed bring-up never leaves the machine
  closed.

### Added

- Probe subsystem in `ordonnanz-client-core::probes`: a DNS A query that records which
  resolver answered (LI-4), a STUN binding request that reads the observed egress (LI-11),
  and a 1400-byte TCP canary that requires a full echo (LI-13), each with a timeout and
  strict response validation.
- `ordonnanzd up` accepts `--probe-dns`, `--probe-stun` and `--probe-canary`; with the
  probes run, only LI-5 (transport) and LI-12 (proxy override) fail and LI-11 is the only
  inconclusive invariant — nothing missing is reported as a pass.
- `ordonnanz-testkit::probe_servers`: loopback DNS, STUN and echo servers for deterministic
  probe tests on every platform.

### Added

- Routing engine (`ordonnanz-route`): compiled rules with exact domains, label-boundary
  suffixes, case-insensitive keywords through Aho-Corasick, IPv4/IPv6 CIDRs, and
  network/process/protocol gates. Domains are decided before addresses, first match wins,
  and an empty rule is a documented catch-all.
- `ordonnanz explain`: prints the rule index, stage and outbound for a domain or address,
  using the same compiled matcher the engine will use, with a CLI fixture test.

### Added

- Rule-set catalogs: `geosite.<tag>.txt` and `geoip.<tag>.txt` text lists compile into the
  routing matcher, so `geosite` and `geoip` tags now actually route. `domain:`, `full:`,
  `keyword:`, bare names, comments and `@attribute` suffixes are supported; `regexp:` and
  `include:` are refused with the file and line instead of being skipped.
- `ordonnanz explain --rule-sets <dir>` loads the catalog; a tag without a catalog fails with
  the rule index, the tag and the flag that fixes it.

### Added

- Static leak analysis (`ORD5201`, `ORD5302`): a direct rule whose domain resolves
  through a tunneled resolver is an error, and a TUN inbound that routes IPv4 by CIDR while
  nothing captures IPv6 is a warning. Both are predictions from the configuration and say so
  in their detail text.
- ADR-0009 lets `ordonnanz-config` depend on `ordonnanz-route`, so `check` and `explain` run
  the same compiled matcher; the layering check keeps every other inversion forbidden.

### Added

- CP-01: the control plane's SQLite store, with bundled SQLite, an in-tree forward and
  backward migration runner, and the v1 tables (`inbounds`, `clients`, `generations`,
  `audit`) with enforced foreign keys, unique client emails and a single current
  generation. Seven tests cover migration, rollback and the constraints.
- ADR-0010 records the bundled-SQLite and migration-runner decision, and why the store is
  kept out of the Android build.

### Added

- CP-02/CP-03/CP-04/CP-08: typed clients with redacted, generated credentials; immutable
  configuration generations with one-command activation and rollback; an append-only audit
  log enforced by database triggers; and verified backups (`VACUUM INTO` plus
  `PRAGMA integrity_check`).
- CP-07: a real control API on axum — health, clients, generations — with one JSON error
  envelope and an OpenAPI document generated from the handlers. `ordonnanz-server serve`
  opens and migrates the database and listens; it refuses a non-loopback bind until
  authentication lands.

### Added

- CP-05: bearer-token authentication with `read`/`write` scopes. Tokens are stored hashed,
  the secret is printed once by `ordonnanz-server token create`, and `token list`/`token
  revoke` manage them. A token without the needed scope gets `403`.
- CP-06: fixed-window rate limits — per token for requests and per client address for
  failed authentication — answering `429` with `Retry-After`.
- The OpenAPI document now declares the bearer scheme, and `serve` passes the client address
  to the limiter.

### Added

- CP-09: `ordonnanz-server restore` verifies a backup's integrity, moves the live database
  aside, clears stale WAL sidecars, copies and migrates the backup; the drill is proved
  end-to-end against the running API. `backup` is now a command too.
- CP-10: inbound list/create/delete endpoints with contract tests.

### Added

- S-01/S-03: the server engine listens, authenticates Trojan CONNECT, relays with
  half-close, replays unauthenticated connections to a fallback, refuses UDP associate
  explicitly, and counts bytes, connections and rejections per inbound. Four end-to-end
  tests run a real TCP echo behind a real inbound.

### Added

- Migration v3 adds an inbound credential column that the API accepts on create and never
  returns.
- `ordonnanz-server serve` now reads inbound rows, starts a listener for every Trojan inbound
  with a credential, reports unsupported or incomplete rows and skips them, and shuts the
  listeners down with the API.
- `GET /api/v1/stats` (read scope) reports per-inbound bytes, connections and rejections from
  the running engine; an end-to-end test spawns the real server, relays Trojan traffic to a
  TCP echo and asserts the counters through the authenticated API.

### Added

- CP-13: `GET /sub/{sub_id}` subscription endpoint (plain, base64 and Clash formats) with a
  random per-client subscription id (migration v4), Trojan and Shadowsocks 2022 SIP002 share
  link encoders with round-trip parity tests, and `inbounds.settings` for the Shadowsocks
  method. Unsupported or incomplete inbounds emit no link.
- The Trojan handshake accepts several credentials in constant-time comparison, and `serve`
  passes the inbound credential plus every enabled client's secret. The end-to-end test
  fetches the public subscription link and authenticates through it.
- Inbound views expose their row `id` so clients and the panel can reference them, and
  client views expose `subscription_id` for the panel's feed link.
- Per-client accounting: the Trojan handshake reports which credential matched, the engine
  attributes bytes and connections to that client's email while keeping the inbound totals,
  and `GET /api/v1/stats/clients` (read scope) exposes the per-client counters. The panel's
  Stats screen shows both tables, and the panel end-to-end test relays a real Trojan flow
  and asserts the client row shows its bytes.
- CP-11/CP-12: the web panel under `ui/panel` (React 19 + TypeScript + Vite) with a token
  sign-in, responsive navigation, light/dark themes on the design tokens, Inbounds,
  Clients and Stats screens, unit tests and a Playwright end-to-end walkthrough against
  the real server. OpenAPI types are generated into `ui/shared/api.d.ts`.

### Added

- Client limits: migration v5 adds `total_bytes`, `used_bytes` and `expires_at`; the engine
  denies expired or quota-exhausted clients without fallback, usage is persisted after each
  attributed flow, and expired or exhausted clients lose their subscription feed.
- `PUT /api/v1/clients/{email}` replaces limits and `enabled`; create accepts optional
  `total_bytes`/`expires_at`; client views expose usage. The panel shows usage and expiry and
  accepts limits on create.
- R-08: `Router::trace` returns a structured route trace (flow, every tested rule with
  hit/miss/skipped, decision, counters) used by `Router::decide` itself, so the decision and
  explanation cannot disagree. `ordonnanz explain` prints it, and its JSON Schema is
  committed as `spec/schema/route-trace.schema.json` with drift checked by `cargo xtask
  schema`.
- C-11: `ordonnanz explain` output is pinned byte-for-byte by committed trace fixtures for a
  domain hit and an address-stage hit.
- R-10: the router counts hits per rule and for the final outbound with atomic counters;
  `hit_counts`, `final_hits` and `outbound_hits` expose them, while `trace` remains pure.
- R-07: `ordonnanz_route::ServerRouter` routes server flows by user, inbound, domain, CIDR
  and network with `Route`, `Egress`, `Balancer` and `Reject` outcomes; egresses reject
  empty or local sources, and `TcpOptions::bind` lets the dialer bind a source address.
- S-06: named balancers with round-robin and failover strategies, a health feed
  (`set_healthy`), fallback selection and `Unavailable` reporting; failover tests cover
  health changes and missing fallbacks.
- The server engine applies `Egress` and `Reject` per authenticated flow, closes unwired
  `Route`/`Balancer` outcomes instead of dialing direct, and leaves policy configuration to
  a later control-plane slice.
- R-09: `Router` carries a generation included in every trace; `HotRouter` hands out cheap
  `Arc` snapshots, swaps replacements only after a successful compile and never disturbs an
  in-flight snapshot. Tests cover in-flight generation isolation, failed compiles keeping
  the old router, and 8,000 decisions under 50 concurrent reloads.
- C-16: quick fixes for eight diagnostic codes — duplicate keys, unterminated strings and
  comments, unknown fields (rename to the suggestion), unsupported `config_version`, numeric
  strings in typed fields, dangling references within two edits, duplicate tags and detour
  cycles. Tests apply each fix and prove the diagnostic disappears; the LSP serves them as
  code actions.
- CL-05: `ordonnanz-dns` now carries the DNS pipeline: name validation, hosts, bounded
  FakeIP pool with reverse map, split rules with ordered fallback servers, LRU cache with
  TTL and serve-stale, answer type/private filtering, and bootstrap-only resolution of
  resolver hostnames. Twelve fixture cases run against a scripted upstream, with unit tests
  for cache, eviction, pool exhaustion and loop avoidance.
- CL-12: `ordonnanz-observe` defines the monitoring event model (probe latency, connection
  open/close, rule hits, DNS queries, state transitions), an append-only monotonic
  `EventLog` with bounded retention and catch-up, consistent counter snapshots, and the
  committed `spec/schema/monitoring-event.schema.json`; the fixture stream round-trips
  through the model.
- CL-07: `ordonnanz-client-core::profiles` adds the profile schema with per-protocol
  credential validation, redacted `Debug`, a `ProfileStore` whose switch validates the detour
  chain (missing member, protocol mismatch, cycle, depth) before writing a new revision and
  swapping the pointer, rollback history, and removal guards. An invalid switch never moves
  the active pointer.
- CNAME chain inspection (B-03 follow-up): `UpstreamAnswer` carries the upstream CNAME
  chain; the DNS pipeline checks normalized targets against the block ladder after the
  name-level miss, returns `DnsError::BlockedCname` attributed to the blocked target,
  retains the chain in the cache for re-evaluation, and never inspects chains under FakeIP.
  Tests cover blocked/attributed targets, allowed cache reuse and FakeIP bypass avoidance.
- B-09 signed daily Merkle root: `ordonnanz-dns::audit` adds `DailyRoot`, `MerkleSigner`
  (Ed25519 over day + leaf count + root, domain-separated Merkle tree) and
  `day_merkle_root` / `verify_daily_root` with a caller-pinned public key; tests cover
  tampering, tail truncation, forged signatures/keys and invalid days.
- Blocklists: `ordonnanz-dns::profiles` adds the validated source licence/provenance
  ledger (`profiles/SOURCES.json`), embedded curated seeds and built-in category profiles
  `ads-trackers`, `telemetry` and opt-in `adult`, with fixture acceptance cases and
  label-boundary false-positive controls; `default_policy()` enables ads-trackers and
  telemetry. App-scoped exceptions are verified by the existing decision-ladder fixture.
- Control API: mutating endpoints (inbounds, clients, generation activation) append
  audit rows with the token name and non-secret detail; `/docs` serves Swagger UI and
  `/docs/openapi.json` serves the generated OpenAPI document; `POST
  /api/v1/clients/{email}/rotate` replaces a client secret without returning it and keeps
  the subscription id. OpenAPI and panel types regenerated.
- TCP termination: ADR-0013 adds `smoltcp` 0.12.0 (0BSD, MSRV 1.80, `medium-ip`) to
  `deny.toml` and `ordonnanz-client-core::netstack`. `TcpTerminator` terminates client TCP
  flows from TUN using AnyIP + a configured client subnet, creates per-SYN listeners,
  dials targets through a `FlowDialer` (`VlessDialer` wraps the real outbound connector),
  maps half-close/FIN/EOF, resets failed dials, accounts bytes in `FlowSummary`, and aborts
  every task/socket on teardown; `run_flow_loop` drives a `TunDevice`. Loopback smoltcp
  client tests cover handshake, half-close response, accounting, dial failure and teardown.
- Client outbound connector: `ordonnanz-client-core::outbound` connects a VLESS outbound
  over raw TCP or XHTTP `stream-one` (with REALITY TLS when configured): UUID parsing,
  `pbk`/`sid`/`pqv` decoding, ClientHello validation, HTTP request head and chunked
  upload/download with upload half-close that keeps the response readable, VLESS
  request/response header exchange, and an `OutboundIo` stream carrying target payload.
  Unsupported flows, encryption modes, XHTTP modes and plain TLS fail closed before
  dialing. Loopback mock-server tests cover raw and XHTTP round trips; the daemon flow
  loop is not wired yet.
- T-01/T-09/T-10: `ordonnanz-transport::tls::handshake` implements the RFC 8446 TLS 1.3
  client handshake (hybrid X25519MLKEM768 or X25519 key exchange, AES-128-GCM/SHA-256,
  AES-256-GCM/SHA-384 and ChaCha20-Poly1305/SHA-256 key schedule and records, encrypted
  server flight, Ed25519/P-256 CertificateVerify, Finished checks, client Finished) and an
  `AsyncRead + AsyncWrite` stream with `close_notify`. `RealityVerifier` checks the
  HMAC-SHA512 certificate signature and optional ML-DSA-65 `pqv` extension; a minimal
  bounds-checked DER certificate reader replaces `x509-parser`. `ml-kem` 0.3.7,
  `ed25519-dalek` 3.0.0 and `p256` 0.14.0 are pure-Rust dependencies. OpenSSL loopback
  tests pass for all three profiles; a manual reference-REALITY oracle run completed the
  handshake and HTTP exchange. Not yet wired into the daemon/dialer.
- T-09/T-10 (progress): ADR-0012 resolves ADR-0007 with a client-only pure-Rust TLS 1.3
  stack; `ordonnanz-transport::tls::hello` builds Chrome/Firefox/Safari ClientHellos with
  `X25519MLKEM768` before `X25519` (required by REALITY servers since v26.9.9), GREASE,
  profile cipher suites/extension order and Chrome's per-connection extension shuffle, plus
  REALITY session-id sealing from the standalone X25519 key share using `ml-kem` 0.3.7;
  deterministic golden fixture `tests/fixtures/tls/clienthello.json`. Handshake/record
  layer not yet implemented.
- T-05 (progress): `ordonnanz-transport::xhttp` implements the XHTTP stream-one framing
  used under REALITY: `XhttpConfig` (`auto`/`stream-one`/`stream-up`/`packet-up`, default
  100–1000 padding, zero upper bound falls back to the default), Chrome fetch-shaped request
  head with Referer `x_padding`, SSE response head (`X-Padding`, `Cache-Control: no-store`,
  `X-Accel-Buffering: no`, CORS), request validation matching Xray's padding placement, and
  an incremental chunked decoder; golden fixture `tests/fixtures/xhttp/stream-one.json`.
  Not yet wired into a dialer/listener and not yet parity-tested against Xray.
- P-10 `pqv`: `decode_pqv`/`verify_pqv_transcript`/`verify_reality_certificate` verify the
  ML-DSA-65 certificate extension over the HMAC-SHA512 transcript using RustCrypto `ml-dsa`
  0.1.3 (ADR-0011, pure Rust, Apache/MIT); a `pqv`-bearing profile without a valid extension
  signature is refused instead of ignoring the post-quantum check.
- P-10 (progress): `ordonnanz-protocols::reality` implements the REALITY client auth
  primitives: X25519 ECDH with low-order rejection (RFC 7748 vector), HKDF-SHA256 auth key,
  session-id layout at ClientHello offset 39 sealed with AES-256-GCM (Hello random nonce,
  zeroed-session-id ClientHello AAD), open/verify helper, certificate HMAC-SHA512 check,
  base64url `pbk` and hex `sid` parsing. Tests cover round-trip, tampering and vectors.
  TLS ClientHello construction and ML-DSA-65 `pqv` verification remain open.
- M-05 (VLESS): `ordonnanz-config::share_link` imports `vless://` links into typed
  outbounds (`uuid`, `flow`, `encryption`, `tls`/REALITY, `transport`) and exports them back
  with a fixed point; unapplied parameters are named in a loss report. `ordonnanz import`
  writes the profile (0600, XDG default or `--output`) and the imported goal-shaped profile
  passes `check` with zero diagnostics and `explain` routes through the outbound.
- P-07: `ordonnanz-protocols::vless` implements the VLESS v0 request/response header
  (version 0, 16-byte UUID, protobuf `Addons{Flow,Seed}`, commands TCP/UDP/Mux/Rvs,
  port-then-address targets), UDP 2-byte length framing, and strict decode errors; committed
  header byte fixtures match byte for byte. `address` gains port-then-address helpers.
- O-01: `ordonnanz-observe::metrics` adds a counters/gauges registry with label validation,
  escaping and deterministic Prometheus exposition; the control API serves `GET /metrics`
  publicly and middleware counts HTTP requests by method, matched route and status. Scrape
  tests cover the control API and the served binary.
- B-09: `ordonnanz-dns::audit` adds the SHA-256/canonical-CBOR hash-chained policy log with
  append and verify (tamper, deletion and reorder detection) plus privacy-preserving block
  counters keyed by day, category and decision with opt-in per-app rows and no domain
  storage. Golden chain fixture and tamper tests pass.
- B-02/B-03: `ordonnanz-dns::blocklist` compiles Hosts, Adblock and domain lists into a
  native artifact with skip reasons, suffix subsumption and dedupe, and decides blocks with
  the hard-deny → exact allow → app allow → suffix allow → category block → allow ladder and
  NXDOMAIN/REFUSED/null-IP shapes. The DNS pipeline applies the policy before hosts, FakeIP
  and resolver selection. Golden compile and decision fixtures pass.
- Routing diagnostics: `ORD4102` reports a rule shadowed by an earlier rule (conservative
  domain/keyword/CIDR/gate coverage proof) and `ORD4104` reports contradictory
  network/protocol conditions; both are warnings with spans and corpus fixtures.
- X-05: `ordonnanz paths [--format human|json]` resolves the XDG path table and config
  search order with specification defaults, absolute-only XDG validation, the
  `XDG_RUNTIME_DIR` state fallback, `ORDONNANZ_CONFIG` precedence and exit 78 on a missing
  home. Unit and binary-level tests cover defaults, custom values, relative values and the
  full table.
- CL-06/X-02: the Linux helper's `SetDnsCapture` now installs port-level capture into the
  guard ruleset (drop UDP/TCP 53 and UDP/TCP 853 after explicit permits), keeps the firewall
  rules/marks so toggling never loses them, and restores the previous ruleset if applying
  fails. Unit and privileged-container tests verify capture on and off.
- CL-11: `ordonnanz-client-core::snapshot` adds `Runtime`/`RuntimeSnapshot` swapping the
  compiled router and DNS pipeline as one pointer: flows finish on their snapshot's
  generation, reload compiles outside every lock and keeps the previous snapshot on failure.
  Tests cover in-flight router/DNS isolation, failed reload, and 2,000 flows created while
  50 reloads run with none lost.
- CL-08: `ordonnanz-client-core::subscriptions` adds conditional provider fetch (`304`
  handling), a validated feed parser, and declarative reconciliation: removed profiles are
  deleted, local edits undone, pins preserved, test results kept only for unchanged content,
  provider order adopted, and empty/malformed/invalid/failed responses leave the group
  untouched. Scripted-provider tests cover each rule.

- D-01: control database migration v6 adds the resolver catalog schema (countries, networks, resolvers, endpoints, probes, scores, policy and local observations). `ordonnanz-control::catalog` validates and atomically loads a seed bundle (HTTPS operator source, observed date, confidence, coverage, monotonic bundle version), reads resolvers by country and reports the highest non-revoked coverage grade; bundled seed and fixture agree.

- Daemon flow loop: `ordonnanzd up --profile` validates the profile, selects the VLESS outbound named by `route.final`, rejects unsupported flows/transports/plain TLS before touching the host, and starts the smoltcp TCP flow loop over the helper TUN. The helper now assigns the tunnel address, installs split routes in table 4242 and policy rules that keep marked transport sockets on the physical table; `ordonnanz-transport` sets `SO_MARK` before connect and verifies the capability, and the daemon probes run beside the flow loop. Linux container tests cover the helper policy state and a 1400-byte canary that crosses the TUN through the real VLESS dialer; LI-12 (proxy override) and LI-11 (tunnel egress) still keep the daemon at exit 3.

- CL-06/X-02: DNS capture now redirects captured UDP/TCP 53 and TCP 853 to a loopback local resolver via an nftables NAT output chain when the daemon provides a port (drop-only remains the fallback without a redirect), excluding loopback, transport-marked and resolver-upstream-marked sockets. `ordonnanz-client-core::dns_server` implements the loopback UDP/TCP resolver over the shared DNS pipeline with A/AAAA wire handling, upstream forwarding on a marked socket, fail-closed blocking shapes and no system-resolver fallback; the daemon wires it from the profile's DNS section and the Linux container test proves a query to a public address is answered through the configured upstream.

- B-07: `ordonnanz-dns::doh` adds the DoH/DoT bypass enforcement policy: REFUSED for known DoH bootstrap names and the RFC 9462 DDR probe (`_dns.resolver.arpa`), enterprise allowlist exceptions for bootstrap names only, and an opt-in port-443 resolver-address block with documented collateral and IP-literal DoH limits. The DNS pipeline consults the policy before hosts/FakeIP/resolution and the fixture corpus pins the decisions.

- Server mid-flow quota cut: the engine's bidirectional relay now meters chunks incrementally and limits each read to the client's remaining allowance, closing active flows exactly when `total_bytes` is reached or `expires_at` passes while idle. The traffic callback receives partial totals at cut/close, quota state is shared across concurrent flows, and tests cover an exact 60/40 byte cut plus an idle expiry cut.

- Client online status: `GET /api/v1/stats/online` reports each client with active authenticated connections and the live count, implemented with an RAII online guard in the server engine meter so error, quota-cut and normal close paths all decrement. The OpenAPI document and panel API types were regenerated and the endpoint is tested for read-scope access.

- Per-client IP limits: control schema v7 adds `clients.ip_limit`, the client API create/PUT and view carry it, the inventory passes it to the engine, and the engine refuses a new source address when the client's active distinct-address count is at the limit while allowing extra connections from an already-active address. Slots free when the last connection from an address closes; OpenAPI and panel types were regenerated.

- Named outbound dialers for server routing: `InboundConfig` carries an `OutboundDialer` table keyed by tag, and `Route` rules or selected balancer members dial through the matching handler with the flow's egress source. A tag with no configured dialer remains rejected without fallback; tests prove route and balancer traffic reaches an unreachable target only through the named dialer.

- D-04: `ordonnanz-control::scoring` adds the deterministic resolver score (RTT, reliability, consistency, DNSSEC, ECS privacy), validation of observation ranges, ranked selection with id tie-breaks, and a hysteresis state machine requiring three wins of at least 0.08 at least 15 minutes apart with loss resets. The scoring/hysteresis fixture passes.

- D-05: `ordonnanz-control::policy` adds the split policy engine: destination classes map to route action, derived resolver slot and firewall state; stored `policy` rows validate exit countries and active catalog resolvers, reject block rules with a resolver or exit, upsert by matcher and bump the global epoch. The policy table fixture and validation tests pass.

- D-03: `ordonnanz-control::measurement` aggregate probe samples into the resolver report: nearest-rank RTT p50/p95 over successful exchanges, failure rate, answer-set consistency, combined DNSSEC evidence, ECS and CHAOS identity, with validation of success RTTs and an empty-sample error. The report fixture passes.

- R-06 audited bypass profile: `ordonnanz-config::bypass` generates the numbered rule list (private/LAN direct, `geosite:ir` direct, `geoip:ir` direct on a separate rule, ads reject, final proxy) with set provenance and an audit renderer. The shipped bypass template and fixture now use those separate rules, synthetic geosite ads fixture added, and the route-probe fixture passes through `ordonnanz explain` for domains, IPs, private addresses and the foreign fallback.

- O-02 per-flow tracing spans: `ordonnanz-observe::spans` records open/close flow spans with optional inbound, outbound, user and resolved-target attribution, ordered rule/DNS/dial/note/close milestones, bounded retention, timestamp validation and deterministic NDJSON export sorted by flow id; the span fixture passes.

- C-12 leak analysis broadened: added ORD5202 (a tunneled rule or final outbound resolves a name through a physical/local resolver), ORD5301 (IPv6 CIDR routed while IPv4 is not captured) and ORD5303 (TUN inbound configured with no rule or final selecting a tunnel outbound), alongside existing ORD5201/ORD5302. Six new clean/invalid fixtures cover split DNS, tunneled resolver parity, uncaptured IPv4 and TUN-without-tunnel; the corpus and docs diagnostics table are updated.

- M-09 conformance harness: added the separate `conformance` workspace crate with a pinned `oracles.json` manifest (wireguard-go, shadowsocks-rust, sing-box, Xray-core commits), environment-only oracle location with no downloads, shell-free binary execution, exact byte comparison reporting the first differing offset, release-tree marker scanning and synthetic oracle/release tests. `cargo xtask conformance` validates the manifest, and `cargo xtask release --dry-run` scans `target/release` when present. The `conformance`/`live` features gate CI-only checks.

- D-06 per-country resolver seed: added the sourced Google Public DNS global resolver (IPv4/IPv6 UDP, DoT, DoH with the official operator URL) to the bundled catalog seed and fixture, and added provenance/coverage assertions over every seeded resolver. The seed still loads as bundle version 1 with CZ.NIC ODVR (L1/CZ) and three global L0 resolvers.

- D-07 DNS leak consistency: added `ordonnanz-client-core::consistency` with expected-triple/query-evidence checks for resolver identity, query egress, connection egress, resolver country and exit country; mismatch reasons name exact values, missing fields stay inconclusive, and run aggregation lets mismatch outrank inconclusive. LI-11 egress equality now also fails when measured DNS query exit and connection egress disagree. Fixture and tests cover every verdict.

- D-08 resolver/catalog CLI flows: added `ordonnanz dns list`, `dns test` and `route set` over the control SQLite resolver catalog and split policy. `dns list` reports country coverage and national/global resolvers (human table or JSON), `dns test` UDP-probes candidates, measures p95/failure/consistency, ranks deterministically and exits 1 on exit-country mismatch, and `route set` validates and updates policy rows with epoch bumps; the commands auto-install the bundled catalog on a fresh database. Integration tests cover JSON/human output, validation failures, local probe measurement, mismatch exit code and unanswered candidates.

- Rule-set freshness diagnostics: `RuleSetCatalog` loads optional `<tag>.meta.json` sidecars and exposes metadata; `ordonnanz check --rule-sets <dir> [--as-of YYYY-MM-DD] [--max-age-days N]` reports `ORD4105` (missing metadata), `ORD4106` (stale) and `ORD4107` (incomplete, unsigned, invalid/future date) with fixture coverage and docs.

- Control API session cookies: migration v8 adds the `sessions` table and `/api/login`, `/api/logout`, `/api/me`. Login exchanges an API token for a random HttpOnly/SameSite=Strict/Secure cookie stored hashed, returns no-store JSON with a per-session CSRF token, and ignores client-supplied session ids (fixation-safe). Cookie mutations require `X-CSRF-Token` (403 `csrf_invalid`), logout revokes the session and clears the cookie, and provider tests cover expiry, revocation, hashing at rest, CSRF and bearer coexistence.

- D-02 resolver discovery: added `ordonnanz-control::discovery` parses DHCPv4 option 6, DHCPv6 DNS/RDNSS options 23/25 and resolv.conf nameservers, deduplicates/normalizes addresses, validates usable resolver addresses and records observations idempotently into `local_observation` with source and timestamp; the discovery fixture passes.

- O-03 accounting export: migration v9 adds `traffic_sample`; the server traffic callback records per-user samples with deterministic UTC timestamps alongside cumulative usage, and `GET /api/v1/accounting/export` exports raw/hour/day series with inclusive `from`/`to` filters in stable order. Samples can be pruned by cutoff without touching usage; fixture and API tests cover aggregation and scope.

- O-04 redaction pass: `ordonnanz-observe::redaction` masks credential fields (tokens, secrets, passwords, cookies, authorization/CSRF headers), UUIDs, long hex/base64 token material and PEM private-key blocks, with `scan` reporting residual patterns. CLI, daemon and server error paths redact before printing; the log-scan fixture proves synthetic secrets never survive redaction.

- O-06 artifact signing: `cargo xtask sign-keygen`, `sign` and `verify-signature` implement Ed25519 signatures over artifact SHA-256 digests with a `<artifact>.sig.json` envelope and caller-pinned public-key verification. Signing writes `0600` seeds and refuses wrong scheme/name/key, digest tampering or bad signatures; tests cover the round trip and failure paths.

- O-08 upgrade path: added an integration test that starts from a raw v1 database with legacy inbound/client rows, upgrades through the full migration chain to schema v9 preserving data and creating new tables, rolls back to v1 across every migration step, and upgrades again. Release dry-run now reports the upgrade-path status.

- M-01 compatibility canonical model: added `ordonnanz_config::canonical` with `CanonicalConfig`, source metadata, endpoints (credential/security/transport/UDP/multiplex/provenance), route and DNS policy, loss report and schema; credentials redact in Debug, tags validate uniquely, `from_root_config` maps native profiles, and the compatibility fixture round-trips JSON with schema coverage.

- M-05/M-06 compatibility share links: extended `import_share_link` and added `export_share_link` for `trojan://`, SIP002 `ss://` (base64url or percent-encoded userinfo, inert plugin loss), `vmess://` base64 JSON (AEAD subset, AlterId/header/ALPN/insecure losses) and `hysteria2://`/`hy2://` (salamander obfs subset, insecure losses). Outbound model gained password/method/obfs fields; the structured loss report snapshots and fixed-point fixtures cover all schemes.

- M-02/M-03/M-04 compatibility importers: added `ordonnanz_config::compat` for sing-box JSON, Xray-core JSON and wg-quick INI into the canonical model with pointer-tagged loss reports. Unsupported outbounds/protocols are rejected, insecure flags are lossy, and wg-quick Pre/Post hooks are stored inert and never executed; fixtures cover each format.

- A-03/A-04 agent knowledge base: added migration v10 `kb_record` + FTS5 `kb_search` with sync triggers, `ordonnanz_control::knowledge` typed lookup/full-text search and atomic bundled seed with provenance validation; fixtures cover failed-seed rollback, FTS updates/deletes and supersession.

- Serve routing policy and hot router: added migration v11 `server_policy`, `ordonnanz_control::server_policy` compile/save/load with generation bumps and failed-compile rollback, `GET`/`PUT /api/v1/routing`, `HotServerRouter` in the route crate, built-in `DirectDialer`, and server startup loading/swapping into live inbounds with an end-to-end integration test covering reject, invalid rollback, restore and restart recovery.

- Hot reload wiring: added `spawn_runtime_resolver` so captured DNS follows runtime snapshot swaps, daemon profile route compilation and a profile-file watcher that revalidates/recompiles router+DNS, swaps atomically and logs rollback on invalid edits, plus a Linux end-to-end helper test; server routing updates swap via the validated API trigger.

- Daemon control socket API: `ordonnanz-control::daemon` provides the `/v1` Unix-socket HTTP API, 0600 socket with peer-uid authentication (`SO_PEERCRED`/`getpeereid`), unified error envelope with CLI exit codes, typed schema fixture and blocking `DaemonClient`; `ordonnanzd serve` owns profiles, lifecycle status, route introspection, DNS status/flush, config apply with diagnostics/diff, logs/events and probe state; CLI adds `status`, `up`, `down`, `apply`, `profile list`, `logs`, `probe`, `events`, `route test`, `dns status` and `dns flush` with integration tests.

- X-06 init units: shipped `packaging/systemd/user/ordonnanzd.service` (simple supervised `ordonnanzd serve` with restart and runtime directory), `packaging/systemd/system/ordonnanz-helper.service` (dedicated user, ambient NET_ADMIN/NET_RAW bounding set, no new privileges, strict system protection, `/dev/net/tun` condition), OpenRC scripts for both daemons, unit-content tests, and `tests/e2e/init-units.sh` wired into the Linux container run to start the daemon through its unit command and verify the control socket plus helper socket.

- T-02 WebSocket transport: added `ordonnanz_transport::ws` with RFC 6455 client/server upgrades over any async stream, masked client frames and strict mask/RSV/length/control-frame validation, 7/16/64-bit payload lengths, ping/pong/close handling, Xray-compatible `Sec-WebSocket-Protocol` early-data smuggling (default 2560, max 8192 bytes) with server echo enforcement, and pinned handshake/early-data fixtures plus loopback and malformed-frame tests.

- T-04 HTTPUpgrade transport: added `ordonnanz_transport::httpupgrade` for bare HTTP/1.1 upgrades over any async stream with request/response validation (status 101, Connection/Upgrade, Sec-WebSocket-Accept), byte-at-a-time head reads to preserve early payload bytes, configurable early write before the 101 response, fixture vectors, loopback and rejection tests.

- P-12 VMess AEAD: added `ordonnanz_protocols::vmess` with nested HMAC-SHA256 KDF, AES-block auth IDs and CRC32, ±120 s timestamp window, 120 s replay filter, sealed request header (length/nonce/payload with auth-ID AAD), inner header encode/decode with padding and FNV1a checksum, response header sealing/opening with SHA-256-derived response keys, chunk framing (2^14 cap), and pinned reference vectors plus truncation/tamper/malformed tests.

- macOS platform backend: added `ordonnanz_platform::macos` with `UtunDevice` (utun kernel-control socket, 4-byte family header framing, MTU setup), `MacosNetwork`/`MacosPlatform` implementing the `Platform` seam through `route`, `ifconfig`, `networksetup` and a PF `ordonnanz` anchor drop rule with permits, IPv6 blackhole handling, DNS restore on teardown, injected-runner command tests, fail-closed checks, and an ignored root-only utun integration test.

- X-04 CLI full command tree: added `completions <bash|zsh|fish>` (clap_complete), `tui [--once] [--json]`, `route list`, `status --watch`, positional `up [PROFILE]` with `--detach`/`--wait`, stdin `apply -`, and aligned exit codes (`64` for clap usage overriding the default `2`, `1` for runtime failures, help/version still `0`); added pinned help/version snapshots, usage/runtime exit tests and TUI/completions control-socket integration coverage.

- K-05 parser fuzzing: expanded the cargo-fuzz `protocol_frames` target to every protocol decoder (WireGuard, Shadowsocks 2022, VLESS, VMess AEAD, address, REALITY), extended the stable 20k-case mutation smoke tests to VLESS/VMess/address decoders, and added the CI `fuzz` job running both targets for 20,000 runs each.

- A-01/A-02 MCP server and tools: added `ordonnanz-agent` JSON-RPC MCP server with NDJSON stdio and `POST /mcp` HTTP transports plus the `ordonnanz-mcp` binary, `profile.plan`, `profile.validate`, `profile.apply` and `verify.run` tools with pinned schemas, real config validation and daemon control API backend, host-minted confirmation tokens bound to plan/config hash, evidence-bundle enforcement (no verified/claimed success without passing suite checks and config hash), machine-readable error codes, and stdio/HTTP integration tests.

- Daemon wiring: `ordonnanzd serve` now loads and persists `ProfileStore` (including VLESS profile mappings, active pointer and rollout history), `SubscriptionGroup` records, `Runtime` snapshot recovery, `EventLog`, logs/events and exported `MetricsRegistry` samples in an atomic 0600 `daemon-state.json` under `--state-dir`; adds startup recovery/backup for corrupt state, fail-closed recovery of missing/invalid active profiles, `MetricsRegistry::{export,restore}`, `ProfileStore::{upsert,deactivate,history}`, and daemon restart persistence tests.

- A-05..A-08 agent selector/evaluation/skill: added deterministic weighted protocol selection with hard filtering and runner-up fallback, strengthened evidence bundles with a four-suite `contract_complete` gate (leak/dns/throughput/latency + bound hash) and `claimed_success`, added a scripted selector/evidence evaluation fixture and `ordonnanz-mcp --eval` dry-run scorer, and shipped the procedure skill at `skills/ordonnanz-agent/SKILL.md` with phase/dry-run tests.

- X-03 polkit privilege helper integration: added the `org.ordonnanz.helper.manage` polkit action XML, helper peer authorization via `SO_PEERCRED` + `pkcheck` (peer pid/uid, explicit denial for missing polkit or non-zero exit), structured `RejectReason::PermissionDenied` in the IPC protocol, helper denial replies/logging, daemon mapping of denial to exit code 77 with a hint, and unit tests for same-uid trust, polkit allow/deny/missing paths and action XML.

- O-09 security review: audited trust boundaries, closed high-severity findings and documented evidence in `docs/security-review.md`: daemon state temp files are created exclusively 0600 before writing credentials, MCP HTTP refuses non-loopback binds without `--allow-remote`, helper polkit uses absolute `/usr/bin/pkcheck`, macOS privileged commands use absolute system paths, and partial evidence cannot claim success.

- P-08 VLESS mux: added `ordonnanz_protocols::mux` with strict Mux.Cool frame encoding/decoding (metadata <= 512, payload <= 65535, New/Keep/End/KeepAlive statuses, data/error options), concurrent session table limits and lifecycle validation, XUDP New/Keep datagram framing with keyed-BLAKE3 global ids, pinned wire-layout fixture, malformed-input/session-limit tests and fuzz/mutation-smoke coverage.

- OpenWrt platform support: added `ordonnanz_platform::openwrt` (`OpenWrtPlatform`) with absolute `/sbin/ip`/`/usr/sbin/nft` route/default/blackhole/permit commands, `inet ordonnanz` nftables fail-closed output rules with loopback/tunnel/mark/permit exceptions, port-53 system-resolver DNS policy (no `resolv.conf` writes), explicit firewall restore, and unit tests; added `packaging/openwrt/` netifd proto handler (`peerdns`/`defaultroute`/`metric`, procd helper/daemon supervision, profile up/down, teardown), procd init service, sample UCI config, musl/apk feed Makefile and README; added `tests/e2e/openwrt.sh` simulation/contract test wired into the Linux container script; cross-target `cargo check` passes for x86_64 and aarch64 musl.

- X-07 packaging: added `packaging/artifacts.json` metadata plus Debian control/postinst/postrm templates, RPM spec, Alpine/OpenWrt APKBUILD, Arch PKGBUILD, Nix flake and deterministic static archive definition; added `cargo xtask package` (`--check`, `--format deb|static|all`, `--output`, `--profile`, `--arch`) that validates all definitions, stages and builds a `.deb` via `dpkg-deb`, builds a deterministic `tar.gz` with fixed tar/gzip metadata, and writes SHA-256 artifact metadata descriptors; added container `tests/e2e/packaging.sh` (wired into `tests/e2e/docker-linux.sh`) which installs/uninstalls the deb with dpkg, verifies binaries/units/init scripts/polkit/service users, extracts/removes the static archive and compares two static builds byte-for-byte; unit tests cover metadata validation, deb staging/modes and deterministic tar bytes.

- Windows platform backend: added `ordonnanz_platform::windows` with `WindowsPlatform` behind the `Platform` seam, Wintun dynamic-DLL session backend (`WintunCreateAdapter`/`WintunStartSession` 4 MiB ring, lossy ring-full sends) and `WintunDevice` implementing `TunDevice`, absolute PowerShell/`sc.exe` command builders for NetTCPIP routes, IPv6 blackhole, NRPT DNS capture/split DNS, fail-closed Windows Firewall default-block kill switch with loopback/server permits, explicit firewall restore, and `ordonnanzd` service install/start/stop/delete commands; unit tests cover scripts, quoting/control-character rejection, state transitions, unsupported DNS ports and Wintun device behavior, with `x86_64-pc-windows-gnu` check/clippy passing.

- O-07 reproducible builds: pinned the release profile (`codegen-units = 1`, `lto = false`, `debug = false`, `incremental = false`, `strip = "none"`) and added `cargo xtask reproducible [--target <triple>] [--source-date-epoch <seconds>]`, which builds the five release binaries twice into isolated target directories with canonical `SOURCE_DATE_EPOCH`/incremental settings and `--remap-path-prefix` for workspace, Cargo home, Rust sysroot and target paths, compares SHA-256 manifests, writes `target/reproducibility/report.json`, and fails on any difference; verified two isolated builds produced identical hashes for all five artifacts, with unit tests for hashing, manifest comparison, remap ordering, epoch validation, profile checks and release dry-run reporting.

- R-03/R-04/R-05 binary rule-set importers: added `ordonnanz_route::ruleset_import` with sing-box `.srs` decoding (zlib, succinct domain matcher, keywords, IP set ranges to CIDRs, explicit unsupported-feature errors), Xray `geosite.dat`/`geoip.dat` protobuf parsing with per-tag and `@attr`/`@!attr` filters, and signed native `.ordr` verification (Ed25519 over SHA-256 payload digest, CBOR metadata, exact/suffix/keyword/CIDR sections) with pinned binary fixtures, manifest and malformed/tamper tests.

- T-03 gRPC transport: added `ordonnanz_transport::grpc` with Xray service-path normalization (`Tun`/`TunMulti` and custom `|` paths), `Hunk`/`MultiHunk` protobuf codec, gRPC frame encoding/decoding with compressed-flag and message/buffer limits, streaming `FrameDecoder`, `GrpcConfig` window/message limits, and real `h2` HTTP/2 client/server streaming over async transports with flow-control-aware chunked sends and receive capacity release; pinned fixture, malformed-frame/limit tests and loopback HTTP/2 tests for both services.

- P-14 TUIC v5 protocol: added `ordonnanz_protocols::tuic` with v5 command encoding/decoding (Authenticate, Connect, Packet, Dissociate, Heartbeat), None/domain/IPv4/IPv6 address codec, TLS exporter token derivation helper and constant-time token verification, UDP fragmentation and a bounded concurrent packet-id reassembler, redacted auth Debug output, pinned fixture plus malformed/error-path tests and fuzz/mutation-smoke coverage.

- P-13 Hysteria 2 protocol: added `ordonnanz_protocols::hysteria2` with QUIC varint codec (1/2/4/8-byte forms, 62-bit limit), HTTP/3 authentication request/response header models and `233 HyOK` status check with constant-time auth comparison, TCP request (`0x401`) and response framing with trailing stream data preserved and reference bounds, UDP datagram framing, fragmentation and reference-compatible defragmentation, deterministic padding ranges, and Salamander BLAKE2b-256 packet obfuscation; pinned protocol fixture plus malformed/truncation tests and fuzz/mutation-smoke coverage.

- P-09 Vision flow: added `ordonnanz_protocols::vision` with VLESS Vision block framing (`command | contentLen(2 BE) | paddingLen(2 BE) | content | padding`, first-block UUID prefix), reference seed padding formula and buffer−21 clamp, explicit block encode/decode, streaming `VisionDecoder` (split-safe parsing, UUID verification, padding discard, raw passthrough after End/Direct), and `VisionWriter` state machine that ends padding with End or Direct on complete TLS application-data records and switches to raw copy; pinned fixture plus malformed/truncation tests and fuzz/mutation-smoke coverage.

- P-15 AnyTLS: added `ordonnanz_protocols::anytls` with the sha256 authentication blob and constant-time verification, seven-byte session frame codec for v1/v2 commands, settings map parsing/encoding, default and custom padding schemes with MD5 fingerprint and reference-compatible write splitting (`cmdWaste` shaping, `c` check marks, packet numbering from 1), and `SessionState` multiplexing state (v2 negotiation, padding updates on mismatch, monotonic stream ids with limits, settings-before-SYN and duplicate-stream rejection alerts, SYNACK outcomes, keepalive replies); pinned protocol fixture plus malformed-input tests and fuzz/mutation-smoke coverage.

- T-07 mKCP: added `ordonnanz_protocols::mkcp` with FNV1a packet/segment codec (Data/ACK/Terminate/Ping, 128-number ACK cap), ARQ session state with MSS splitting, send-window and in-flight/remote-window limits, RTO retransmission, out-of-order receive buffering, duplicate re-ACK, termination handling, pinned layout fixture, malformed-input tests and fuzz/mutation coverage.

- Goal LI-11/LI-12 evidence: added VLESS UDP association streaming (`connect_vless_udp`, `VlessUdpClient`) with two-byte framing and a `stun_binding_through_vless` probe so LI-11 measures the tunnel egress inside the configured VLESS/XHTTP/TLS path; the daemon now compares it with the resolved single-hop server endpoint, performs LI-12 proxy readback (environment variables, `/etc/environment`, `environment.d`), and reports connected only when all invariants pass; updated the daemon helper test with a real UDP-forwarding mock VLESS server and STUN server and revised operations docs.

- P-11 REALITY server scope decision: recorded in `docs/p11-reality-server-decision.md` as deferred/closed for the current client-only scope under ADR-0012 (server TLS 1.3 accept and server-side REALITY authentication/fallback are absent and not required by the connectivity goal); no server implementation is claimed.

- P2 exit gate: recorded demonstrated gate evidence in `docs/p2-exit-gate.md` after pinned wireguard-go and shadowsocks-rust byte-parity tests passed, ADR-0012 resolved the TLS dependency for Trojan, and the privileged Linux container run passed 72 client-core leak/flow/NAT tests, both oracle parity integration tests, CLI build and the network-namespace smoke.

- P-05 SS2022 UDP parity: added pinned shadowsocks-rust e697eb2 known-answer fixture (`tests/fixtures/ss2022/shadowsocks-rust-udp.json`) and integration test covering the client-to-server UDP packet and the server-to-client response header; added `ServerDatagramHeader`, `DecodedServerDatagram`, `encode_server_datagram` and `decode_server_datagram` to `ordonnanz-protocols::ss2022` and verified both packets match shadowsocks-rust byte-for-byte.

- P-01 WireGuard byte parity: added pinned `wireguard-go` b3bc704 known-answer fixture (`tests/fixtures/wireguard/wireguard-go.json`, deterministic static/ephemeral keys, TAI64N timestamp, indices, initiation/response and both transport directions) and integration test; fixed four oracle-caught transcript bugs in `ordonnanz-protocols::wireguard` (InitialChainKey vs InitialHash, peer static mix, KDF1-vs-KDF2 MixKey/KDF3 zero-PSK path, and handshake AEAD associated data) so initiation, response and bidirectional transport match wireguard-go byte-for-byte.

- T-06 QUIC transport: added `ordonnanz-transport::quic` wrapping quinn 0.11.12 and rustls 0.23 with the ring provider (ADR-0014 scopes rustls to QUIC while the ADR-0012 custom TLS stack stays on VLESS/REALITY), validated `QuicConfig` (ALPN, explicit idle timeout, keepalive, stream concurrency, datagram buffer, initial MTU, migration policy), explicit fail-closed `ZeroRttPolicy` (`Disabled` default, `Opportunistic` fallback, `Required` rejection), stream/datagram session plumbing, and host tests for full handshake with stream/datagram echo, 64 KiB echo across a deterministic 1-in-7 packet-loss UDP proxy, closed-endpoint failure and 0-RTT policy behavior; added the QUIC transport book page and ADR-0014.

- Native mobile apps: added the Android Kotlin/Compose shell under `bindings/android` (`OrdonnanzVpnService` with blocking full-tunnel `VpnService.Builder`, fd detach/ownership, foreground notification, Quick Settings tile, network callback, single-owner `TunnelController`/`CoreFacade`, permission/import/diagnostics UI, Gradle wrapper and host JVM tests including a generated Kotlin UniFFI binding contract test against the Rust core) and the iOS SwiftUI app plus `NEPacketTunnelProvider` extension under `bindings/ios` (`PacketPump` batch ingest/drain, `NETunnelController` permission/status, App Group profile store, rule-set cache, log ring, on-demand rules, memory guard, XcodeGen spec, simulator/device SDK typecheck and Swift binding contract test against the Rust core); added `import_profile` UniFFI share-link import with structured losses and updated generated Kotlin/Swift bindings and docs.

- Mobile UniFFI bindings: added `uniffi` 0.33 workspace dependency, `ordonnanz-mobile` facade (typed `CoreConfig`/`RouteRule`/`DnsConfig`/`Stats`/`LogEvent`/`LeakReport` records, structured `CoreError` enum, coalesced `CoreObserver`/`CoreEvent` callback contract, TUN fd ownership with single-attach and close-on-detach, flat batch `ingest`/`drain` with frame validation, async `start`/`stop`/`probe_leaks`, atomic `apply_config`, pollable stats/logs and honest inconclusive leak rows), `ordonnanz-bindgen` binary, and `cargo xtask bindings [--check]` generation/drift checks producing committed Kotlin and Swift bindings under `bindings/generated/`; added Rust interface tests and the mobile bindings book page.

- Gaming mode (G-01..G-10): added `ordonnanz-gaming` with JSONC profile schema/validation, endpoint discovery and source/TTL/CDN policy, idle/loaded measurement harness with median/p95/loss/RFC 3550 jitter, weighted path scoring with disqualification and sustained-switch hysteresis/cooldown/hourly cap/session pinning, nftables DSCP plus `fq_codel`/`cake` qdisc plans, NAT type/regression and console port guidance, simple-mode/expert surface and diagnostic decomposition, snapshot/restore-token bounded background pause with automatic expiry, crash recovery and read-back verification for Windows/macOS/Linux command backends, and sealed before/after/control evidence bundles that refuse improvement claims without a verified improved bundle plus one-command rollback; added pinned fixtures, integration tests with injectable pause runners, and the gaming mode book page.

### Changed

### Fixed

- REALITY/XHTTP interop fixes found by the live profile and pinned Xray oracle:
  RFC 8879 `compress_certificate` extension now writes the scheme-list byte length (not
  algorithm count), VLESS/Mux/XUDP address framing uses Xray's type bytes (1 IPv4, 2 domain,
  3 IPv6) instead of SOCKS5 types, and TUN packet I/O no longer uses seek-based
  `tokio::fs::File` on the non-seekable descriptor (fixed `ESPIPE` on real traffic).
- The helper's socket was created world-accessible between `bind` and `chmod`. It is now
  created with `umask 0177` (owner-only) and every connection is checked against
  `SO_PEERCRED`, so another local user cannot ask a root helper to install routes.
- Duplicate detection in clients and tokens uses SQLite's unique-constraint code instead of
  matching error text.
- The rate limiter prunes expired windows once its map grows, so many client addresses cannot
  grow memory without bound.

## [0.1.0] - 2026-12-22

- First Ordonnanz release, distributed as manual downloads with SHA-256 checksums.
