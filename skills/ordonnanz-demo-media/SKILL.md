---
name: ordonnanz-demo-media
description: Record or refresh Ordonnanz desktop walkthroughs and illustrated tutorial clips, including the DEMO overlay, WebP posters, versioned captions and playback checks. Use for documentation media and capture templates.
---

# Ordonnanz tutorial media

Work from the workspace root. A recording shows one user action and its observable
result. Read the current guide and the corresponding screen, labels, bridge types
and tests first. Run `npm --prefix website run sync` and search
`website/static/llms/demos.json` for the ID, version and every affected section.
Reuse an existing ID when updating the same lesson across pages.
For changes to the desktop UI itself, follow [ordonnanz-desktop-ui](../ordonnanz-desktop-ui/SKILL.md)
and verify the layout shown in the lesson before recording.

## Capture

Use [capture.mjs](scripts/capture.mjs) with Node, the panel's Playwright Core,
the site's JSON5 parser and a local Chromium browser. Install the locked
dependencies of the relevant packages if missing. Set `DEMO_BROWSER` locally
when the default Playwright browser is unavailable. Keep raw frames in a fresh
temporary directory. The helper creates each output folder and refuses reuse.

```bash
work=$(mktemp -d)
skill=skills/ordonnanz-demo-media
npm --prefix ui/desktop run build -- --outDir "$work/webview"
DEMO_DIST="$work/webview" node "$skill/scripts/capture.mjs" dns "$work/dns"
node "$skill/scripts/capture.mjs" build "$work/build"
```

**Desktop.** The original recordings used the built React webview at 1240 × 840,
light theme, 1× scale and advanced navigation. Playwright captured viewport PNGs
at each action. The helper serves only local build assets at a reserved origin,
blocks service workers and WebSockets and installs a simulated Tauri bridge before
React starts. Keep the capture separate from production code. No live daemon,
provider key, account, tunnel or desktop screen recorder is needed.

The runnable DNS example opens the screen directly. For another workflow adapt
`desktop()` in a scratch copy, adding the scenario ID to the dispatch and route
guards. Model the exact requests in `ui/desktop/src/daemonApi.ts` and
`bridge/client.ts` under the desktop source tree. Use fictional profiles,
reserved domains and documentation addresses. Reject unknown bridge actions.
Drive real controls by role and exact accessible name. Confirm the page heading
after navigation, especially **Core** versus **Routing Core**. For a connection
demo, hold the simulated up/down promise to show startup and teardown, then wait
for both the status panel and header to agree before capturing the final frame.

- Use a 70 px navy strip (`#101d36`) with a gold DEMO badge, white 23 px
  instruction and a 30 px orange ring (`#ea6400`). Keep targets above the strip.
- Move the ring between control bounds in five eased steps at 10 fps. Hold the
  target for about two seconds and the readable result for three or four seconds.
  Hide the pointer when it obscures a value. Pick a clear result for the poster.
- Review every frame, including transitions. A simulated pass illustrates how
  to read the UI. It supplies no evidence of network performance or connectivity.

**Illustrated example.** For CLI, server or conceptual exercises, use the
[three-step layout](assets/cards.html) and [lesson inputs](assets/lessons.json).
Each ID has a title and three pairs of display text and plain-language hints.
The helper renders text without executing the commands. Confirm commands and
expected outcomes independently against the guide. Use the SIMULATED EXAMPLE
header, highlight one row for five seconds, advance the progress bar by thirds
and use frame zero as the poster. Shorten overflowing copy. Keep full commands
and prerequisites in the article.

## Encode and inspect

Run the following in one shell after reviewing the frames. Use `id=build` with
`fps=5` and `crf=22` for the illustrated example. The desktop defaults below
match the later recordings. The timeline repeats the last filename so the
concat reader honors its hold. Limit the output to the sum of durations.

```bash
id=dns
fps=10
crf=23
(
  set -eu
  cd "$work/$id"
  duration=$(awk '/^duration / { total += $2 } END { print total }' frames.txt)
  ffmpeg -n -v error -f concat -safe 1 -i frames.txt -t "$duration" \
    -map 0:v:0 -an -vf "fps=$fps" -c:v libx264 -crf "$crf" -pix_fmt yuv420p \
    -map_metadata -1 -fflags +bitexact intermediate.mp4
  ffmpeg -n -v error -i intermediate.mp4 -map 0:v:0 -c:v copy \
    -map_metadata -1 -map_metadata:s:v -1 -map_chapters -1 -fflags +bitexact \
    -bsf:v filter_units=remove_types=6 -movflags +faststart "$id.mp4"
  ffmpeg -v error -xerror -i intermediate.mp4 -f framemd5 before.txt
  ffmpeg -v error -xerror -i "$id.mp4" -f framemd5 after.txt
  cmp before.txt after.txt
  cwebp -quiet -lossless -metadata none poster.png -o "$id.webp"
  ffprobe -v error -show_entries stream=codec_name,width,height,duration:stream_tags:format_tags:chapter -of json "$id.mp4"
  webpinfo "$id.webp"
  ffmpeg -v error -xerror -i "$id.mp4" -f null -
)
```

The second pass removes the encoder tag added by the first pass. Leave
`intermediate.mp4` in temporary storage. The SEI filter applies to these silent
SDR H.264 captures only. Other formats may
carry required display information or subtitles there. Expect one H.264 video
stream, no audio or chapters, and a single lossless WebP image. Inspect the
encoded result, tags and poster before use. When remuxing an existing clip,
compare decoded frame timings and hashes with `ffmpeg -v error -i INPUT -f framemd5 -`.
Stop on unexpected differences. Avoid unnecessary re-encoding.

## Place and verify

1. Keep the matching `.mp4`, `.webp` and `.html` in `docs/book/src/media/`.
   Use a lowercase letter or digit followed by lowercase letters, digits or
   hyphens. Follow `dns.html` for desktop or `build.html` for illustrated media.
   Keep the figure class, relative URLs, accessible title, controls, inline
   playback and `preload="none"`. Omit autoplay.
2. Below the video give the screen and task, simulation type, platform if
   applicable, actual recorded version, creation date in a time element and
   measured seconds. Preserve the original version and date on text-only edits.
   Check version warnings from sync against the UI before replacing a clip.
3. Put `{{#include media/dns.html}}` on its own line between blank lines under
   the relevant heading in `docs/book/src/*.md` or `website/content/`. Substitute
   the correct ID. Give the equivalent actions, result and limits in nearby prose.
4. Run `npm --prefix website run typecheck` and `npm --prefix website run build`.
   Inspect the generated inventory and every affected page under the configured
   base URL. Compare source and built MP4 and WebP bytes. Verify at 390 and
   1440 px that posters load, captions fit, the MP4 waits for play, time advances,
   pause and seeking work and the final result remains readable. Test the book
   separately when available. Report checks and gaps. Publishing is separate.
