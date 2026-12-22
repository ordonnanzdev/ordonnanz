//! The three profile templates that ship with the checker.
//!
//! Each template is also a fixture: one that stops validating fails CI, so the first
//! document a new user copies cannot be broken.

/// One shipped template.
pub struct Template {
    /// Stable name used on the command line.
    pub name: &'static str,
    /// One line describing when to use it.
    pub summary: &'static str,
    /// The document, comments included.
    pub body: &'static str,
}

/// Every template, in the order the command lists them.
pub const TEMPLATES: &[Template] = &[
    Template {
        name: "bypass",
        summary: "Iranian destinations direct, everything else through the exit",
        body: include_str!("../templates/bypass.ordn"),
    },
    Template {
        name: "full-tunnel",
        summary: "Every flow through the exit, both address families captured",
        body: include_str!("../templates/full-tunnel.ordn"),
    },
    Template {
        name: "server",
        summary: "A VLESS inbound whose users live in the server database",
        body: include_str!("../templates/server.ordn"),
    },
];

/// Look a template up by name.
pub fn template(name: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|template| template.name == name)
}
