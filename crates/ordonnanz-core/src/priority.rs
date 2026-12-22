//! Shared TUN scheduling settings. All orders serve every class.

use serde::{Deserialize, Serialize};

/// Preferred order when several types of tunnel traffic are ready.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityOrder {
    /// Favor streaming, then uploads.
    #[default]
    PlaybackUploadDownload,
    /// Favor streaming, then downloads.
    PlaybackDownloadUpload,
    /// Favor uploads, then streaming.
    UploadPlaybackDownload,
    /// Favor uploads, then downloads.
    UploadDownloadPlayback,
    /// Favor downloads, then streaming.
    DownloadPlaybackUpload,
    /// Favor downloads, then uploads.
    DownloadUploadPlayback,
}

impl PriorityOrder {
    /// Which half of a busy connection gets polled first.
    pub fn upload_first(self) -> bool {
        matches!(
            self,
            Self::PlaybackUploadDownload
                | Self::UploadPlaybackDownload
                | Self::UploadDownloadPlayback
        )
    }
}

/// How many turns higher-ranked classes get during contention.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityStrength {
    /// Rotate one packet at a time through the selected order.
    Equal,
    /// Serve two first-choice packets, then alternate the other classes.
    Moderate,
    /// Serve four first-choice packets, then favor second over third two to one.
    #[default]
    Strong,
}

/// Per-session policy. Missing fields use the original scheduling behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunPriority {
    /// Order for playback and transfer replies.
    pub order: PriorityOrder,
    /// Weight given to earlier entries in the order.
    pub strength: PriorityStrength,
    /// Maximum priority packets before a waiting ordinary reply (1, 2 or 4).
    pub normal_interval: u8,
}

impl Default for TunPriority {
    fn default() -> Self {
        Self {
            order: PriorityOrder::default(),
            strength: PriorityStrength::default(),
            normal_interval: 4,
        }
    }
}

impl TunPriority {
    /// Keep a bounded turn for ordinary traffic.
    pub fn is_valid(self) -> bool {
        matches!(self.normal_interval, 1 | 2 | 4)
    }
}
