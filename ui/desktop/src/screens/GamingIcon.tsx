import { useState } from "react";
import sources from "./gamingIconSources.json";
import type { Choice } from "./GamingCombo";

// Keep artwork local and separate from the JavaScript bundle. Only rendered
// titles request an asset, and user-provided IDs never become URLs.
const icons = import.meta.glob<string>("../assets/gaming/*.webp", {
  eager: true, import: "default", query: "?no-inline",
});

export function GamingIcon({title, caption = false}: {title: Choice; caption?: boolean}) {
  const [failed, setFailed] = useState<string>();
  const src = icons["../assets/gaming/" + title.id + ".webp"];
  const initials = title.id === "civ2" ? "II" : Array.from(title.name.trim())[0]?.toUpperCase() || "?";
  if (!src || failed === src) {
    return <span className="game-icon" dir="auto" aria-hidden="true">{initials}</span>;
  }
  const source = sources[title.id as keyof typeof sources];
  const label = source + " icon";
  return <span className={caption ? "game-icon game-icon--caption" : "game-icon"}
    role="img" aria-label={label} title={label} data-source={source}>
    <img src={src} alt="" draggable={false} loading="lazy" onError={() => setFailed(src)} />
    <span className="game-icon-source" aria-hidden="true">
      {caption ? source : <svg viewBox="0 0 16 16" fill="none" stroke="currentColor"
        strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
        {source === "Original" ? <path d="M3 8l3 3 7-7"/> :
          <path d="M3 13l3-1 7-7-2-2-7 7z" strokeWidth="1.8"/>}
      </svg>}
    </span>
  </span>;
}
