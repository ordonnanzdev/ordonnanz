//! Generated artifacts: one definition per committed file.
//!
//! Every artifact names the command that produces it, so a drift failure tells the reader
//! exactly what to run instead of "regenerate something".

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// A generated file and the command that produces it.
pub struct Artifact {
    /// Repository-relative path.
    pub path: &'static str,
    /// The xtask command that regenerates exactly this file.
    pub command: &'static str,
    /// Full file content.
    pub content: String,
}

const SCHEMA_PATH: &str = "spec/schema/config.schema.json";
const SCHEMA_EXAMPLE_PATH: &str = "spec/schema/examples/minimal.json";
#[cfg(not(target_os = "android"))]
const OPENAPI_PATH: &str = "spec/openapi/openapi.json";
const TOKENS_SOURCE: &str = "ui/tokens/tokens.json";
const TOKENS_CSS_PATH: &str = "ui/tokens/dist/tokens.css";
const ROUTE_TRACE_SCHEMA_PATH: &str = "spec/schema/route-trace.schema.json";
const EVENT_SCHEMA_PATH: &str = "spec/schema/monitoring-event.schema.json";

const KNOWN_TOKEN_SECTIONS: &[&str] = &[
    "color",
    "themePacks",
    "appearance",
    "accent",
    "density",
    "transparency",
    "radius",
    "space",
    "motion",
    "font",
];
const REQUIRED_COLORS: &[&str] = &[
    "bg",
    "surface",
    "surface-raised",
    "border",
    "border-strong",
    "text",
    "text-muted",
    "primary",
    "on-primary",
    "primary-hover",
    "accent-fill",
    "on-accent",
    "link",
    "selected",
    "logo",
    "focus-ring",
    "danger",
    "success",
    "warning",
];

/// Shared scrollbar chrome for every UI that imports the generated tokens sheet. The
/// scrollbar uses semantic tokens only, so it follows light/dark appearance and every
/// theme pack without per-app overrides. WebKit/Chromium use the pseudo-elements;
/// Firefox (which has no `::-webkit-scrollbar`) gets the standard properties instead.
const SCROLLBAR_CSS: &str = r#":root {
  color-scheme: light dark;
}

[data-theme="light"] {
  color-scheme: light;
}

[data-theme="dark"] {
  color-scheme: dark;
}

*::-webkit-scrollbar {
  width: 10px;
  height: 10px;
}

*::-webkit-scrollbar-track,
*::-webkit-scrollbar-corner {
  background: transparent;
}

*::-webkit-scrollbar-thumb {
  background-color: var(--border-strong);
  border: 2px solid transparent;
  border-radius: var(--radius-pill);
  background-clip: padding-box;
}

*::-webkit-scrollbar-thumb:hover {
  background-color: var(--text-muted);
}

*::-webkit-scrollbar-thumb:active {
  background-color: var(--text);
}

*::-webkit-scrollbar-button {
  display: none;
}

@supports not selector(::-webkit-scrollbar) {
  * {
    scrollbar-width: thin;
    scrollbar-color: var(--border-strong) transparent;
  }
}

"#;

/// The workspace root, derived from this crate's location so the command works from any
/// directory and never reads an environment variable.
pub fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Every generated artifact, rendered in memory.
pub fn artifacts(root: &Path) -> Result<Vec<Artifact>> {
    let schema = ordonnanz_config::schema_json().context("rendering the config schema")?;
    let mut example = ordonnanz_config::MINIMAL_EXAMPLE.trim_end().to_string();
    example.push('\n');
    let artifacts = vec![
        Artifact {
            path: SCHEMA_PATH,
            command: "schema",
            content: schema,
        },
        Artifact {
            path: SCHEMA_EXAMPLE_PATH,
            command: "schema",
            content: example,
        },
        Artifact {
            path: TOKENS_CSS_PATH,
            command: "tokens",
            content: render_tokens_css(root)?,
        },
        Artifact {
            path: ROUTE_TRACE_SCHEMA_PATH,
            command: "schema",
            content: ordonnanz_route::trace::schema_json()
                .context("rendering the route trace schema")?,
        },
        Artifact {
            path: EVENT_SCHEMA_PATH,
            command: "schema",
            content: ordonnanz_observe::event_schema_json()
                .context("rendering the monitoring event schema")?,
        },
        #[cfg(not(target_os = "android"))]
        Artifact {
            path: OPENAPI_PATH,
            command: "openapi",
            content: ordonnanz_control::openapi_json().context("rendering the OpenAPI document")?,
        },
    ];

    Ok(artifacts)
}

/// Write the selected artifacts, creating parent directories.
pub fn write(root: &Path, selected: &[Artifact]) -> Result<()> {
    for artifact in selected {
        let path = root.join(artifact.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::write(&path, artifact.content.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!("wrote {}", artifact.path);
    }
    Ok(())
}

/// Report every artifact whose committed content differs from what would be generated.
pub fn drift(root: &Path, selected: &[Artifact]) -> Result<Vec<&'static str>> {
    let mut drifted = Vec::new();
    for artifact in selected {
        let path = root.join(artifact.path);
        match fs::read_to_string(&path) {
            Ok(existing) if existing == artifact.content => {}
            Ok(_) => drifted.push(artifact.path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                drifted.push(artifact.path);
            }
            Err(error) => {
                return Err(
                    anyhow::Error::new(error).context(format!("cannot read {}", artifact.path))
                );
            }
        }
    }
    Ok(drifted)
}

fn render_tokens_css(root: &Path) -> Result<String> {
    let source = root.join(TOKENS_SOURCE);
    let raw =
        fs::read_to_string(&source).with_context(|| format!("cannot read {}", source.display()))?;
    let document: serde_json::Value =
        serde_json::from_str(&raw).with_context(|| format!("{TOKENS_SOURCE} is not valid JSON"))?;

    let object = document
        .as_object()
        .with_context(|| format!("{TOKENS_SOURCE} must be a JSON object"))?;
    for key in object.keys() {
        if !KNOWN_TOKEN_SECTIONS.contains(&key.as_str()) {
            bail!("{TOKENS_SOURCE} has unknown section `{key}`");
        }
    }

    let mut css = String::from(
        "/* Generated by `cargo xtask tokens` from ui/tokens/tokens.json. Do not edit. */\n\n",
    );

    css.push_str(":root {\n");
    push_theme(&mut css, &document, "light")?;
    push_scale(&mut css, &document, "appearance", "appearance")?;
    push_scale(&mut css, &document, "accent", "accent")?;
    push_scale(&mut css, &document, "density", "density")?;
    push_scale(&mut css, &document, "transparency", "transparency")?;
    push_scale(&mut css, &document, "radius", "radius")?;
    push_space(&mut css, &document)?;
    push_scale(&mut css, &document, "motion", "motion")?;
    push_scale(&mut css, &document, "font", "font")?;
    css.push_str("}\n\n");

    css.push_str("[data-theme=\"dark\"] {\n");
    push_theme(&mut css, &document, "dark")?;
    css.push_str("}\n\n");

    let packs = document
        .get("themePacks")
        .and_then(serde_json::Value::as_object)
        .context("tokens are missing the themePacks section")?;
    if packs.is_empty() {
        bail!("tokens themePacks must define at least one pack");
    }
    for (name, pack) in packs {
        let appearance = pack
            .get("appearance")
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("themePacks.{name}.appearance must be a string"))?;
        if !matches!(appearance, "light" | "dark" | "system") {
            bail!("themePacks.{name}.appearance must be light, dark or system");
        }
        let colors = pack
            .get("colors")
            .and_then(serde_json::Value::as_object)
            .with_context(|| format!("themePacks.{name}.colors must be an object"))?;
        for required in REQUIRED_COLORS {
            if !colors.contains_key(*required) {
                bail!("themePacks.{name}.colors is missing {required}");
            }
        }
        if appearance == "system" {
            css.push_str(&format!("[data-theme-pack=\"{name}\"] {{\n"));
        } else {
            css.push_str(&format!(
                "[data-theme-pack=\"{name}\"][data-theme=\"{appearance}\"] {{\n"
            ));
        }
        css.push_str(&format!("  --theme-pack: {name};\n"));
        for (color_name, value) in colors {
            let value = value.as_str().with_context(|| {
                format!("themePacks.{name}.colors.{color_name} must be a string")
            })?;
            css.push_str(&format!("  --{color_name}: {value};\n"));
        }
        css.push_str("}\n\n");
    }

    css.push_str(
        ":where(button, input, select, a, [tabindex]):focus-visible {\n  outline: 2px solid var(--focus-ring);\n  outline-offset: 2px;\n}\n\n@media (prefers-reduced-motion: reduce) {\n  *, *::before, *::after {\n    animation-duration: 0.01ms !important;\n    transition-duration: 0.01ms !important;\n  }\n}\n\n",
    );
    css.push_str(SCROLLBAR_CSS.trim_end_matches('\n'));
    css.push('\n');

    Ok(css)
}

fn push_theme(css: &mut String, document: &serde_json::Value, theme: &str) -> Result<()> {
    let colors = document
        .get("color")
        .and_then(|color| color.get(theme))
        .and_then(serde_json::Value::as_object)
        .with_context(|| format!("tokens are missing color.{theme}"))?;

    for (name, value) in colors {
        let value = value
            .as_str()
            .with_context(|| format!("color.{theme}.{name} must be a string"))?;
        css.push_str(&format!("  --{name}: {value};\n"));
    }
    Ok(())
}

fn push_scale(
    css: &mut String,
    document: &serde_json::Value,
    section: &str,
    prefix: &str,
) -> Result<()> {
    let values = document
        .get(section)
        .and_then(serde_json::Value::as_object)
        .with_context(|| format!("tokens are missing the `{section}` section"))?;

    for (name, value) in values {
        let value = value
            .as_str()
            .with_context(|| format!("{section}.{name} must be a string"))?;
        css.push_str(&format!("  --{prefix}-{name}: {value};\n"));
    }
    Ok(())
}

fn push_space(css: &mut String, document: &serde_json::Value) -> Result<()> {
    let values = document
        .get("space")
        .and_then(serde_json::Value::as_array)
        .context("tokens are missing the `space` array")?;

    for (index, value) in values.iter().enumerate() {
        let number = value
            .as_u64()
            .with_context(|| format!("space[{index}] must be a non-negative integer"))?;
        css.push_str(&format!("  --space-{index}: {number}px;\n"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relative_luminance(hex: &str) -> Result<f64> {
        let text = hex
            .trim()
            .strip_prefix('#')
            .context("color must start with #")?;
        if text.len() != 6 {
            bail!("color must be #RRGGBB: {hex}");
        }
        let mut channels = [0.0_f64; 3];
        for (index, slot) in channels.iter_mut().enumerate() {
            let value = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
                .with_context(|| format!("invalid hex color {hex}"))?
                as f64
                / 255.0;
            *slot = if value <= 0.039_28 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            };
        }
        Ok(0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2])
    }

    fn contrast_ratio(foreground: &str, background: &str) -> Result<f64> {
        let first = relative_luminance(foreground)?;
        let second = relative_luminance(background)?;
        Ok((first.max(second) + 0.05) / (first.min(second) + 0.05))
    }

    fn assert_pair(foreground: &str, background: &str, minimum: f64) -> Result<()> {
        let ratio = contrast_ratio(foreground, background)?;
        if ratio + f64::EPSILON < minimum {
            bail!("contrast {ratio:.2} is below {minimum:.1} for {foreground} on {background}");
        }
        Ok(())
    }

    #[test]
    fn shipped_theme_packs_meet_contrast_floor() {
        let root = workspace_root();
        let tokens: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(root.join(TOKENS_SOURCE)).expect("tokens readable"),
        )
        .expect("tokens json");
        let fixtures: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(root.join("ui/tokens/contrast.json"))
                .expect("contrast fixture readable"),
        )
        .expect("contrast json");
        let pairs = fixtures["pairs"].as_array().expect("pairs array");
        let packs = tokens["themePacks"].as_object().expect("themePacks object");
        assert!(packs.len() >= 4, "all shipped theme packs must be present");
        for (name, pack) in packs {
            let colors = pack["colors"].as_object().expect("pack colors");
            for pair in pairs {
                let foreground = pair["fg"].as_str().expect("fg");
                let background = pair["bg"].as_str().expect("bg");
                let minimum = pair["min"].as_f64().expect("min");
                let fg = colors[foreground].as_str().expect("fg color");
                let bg = colors[background].as_str().expect("bg color");
                assert_pair(fg, bg, minimum).unwrap_or_else(|error| {
                    panic!("theme pack {name} failed {foreground}/{background}: {error}")
                });
            }
        }
    }

    #[test]
    fn a_deliberately_broken_contrast_pair_is_rejected() {
        assert!(assert_pair("#777777", "#888888", 4.5).is_err());
        assert!(assert_pair("#0D162B", "#FFFFFF", 4.5).is_ok());
    }

    #[test]
    fn rendered_tokens_theme_native_scrollbars() {
        let css = render_tokens_css(&workspace_root()).expect("renders");
        for expected in [
            "color-scheme: dark;",
            "color-scheme: light;",
            "*::-webkit-scrollbar {",
            "*::-webkit-scrollbar-thumb {",
            "background-color: var(--border-strong);",
            "background-color: var(--text-muted);",
            "background-color: var(--text);",
            "border-radius: var(--radius-pill);",
            "@supports not selector(::-webkit-scrollbar)",
            "scrollbar-color: var(--border-strong) transparent;",
            "scrollbar-width: thin;",
        ] {
            assert!(css.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn rendered_tokens_include_pack_selectors_and_runtime_scales() {
        let css = render_tokens_css(&workspace_root()).expect("renders");
        for expected in [
            "[data-theme-pack=\"daylight\"][data-theme=\"light\"]",
            "[data-theme-pack=\"midnight\"][data-theme=\"dark\"]",
            "[data-theme-pack=\"frost\"][data-theme=\"light\"]",
            "[data-theme-pack=\"high-contrast\"][data-theme=\"dark\"]",
            "--appearance-default: system;",
            "--accent-default: gold;",
            "--density-compact: 0.88;",
            "--transparency-frost: 0.86;",
            "--motion-reduced: 0.01ms;",
        ] {
            assert!(css.contains(expected), "missing {expected}");
        }
    }
}
