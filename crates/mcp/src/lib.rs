mod auth;
mod hub;
pub mod install;
mod meetings;
mod policy;
mod remote;
mod server;
mod settings;
mod source;
mod tools;

pub use hub::{
    AgentHub, CaptionLine, Event, EventKind, FreeWriting, FreeWritingAsk, MeetingOutcome,
    MeetingProposal, NewProposal, NewReactionProposal, Outcome, Proposal, ProposalImage,
    ProposalMention, ReactionOutcome, ReactionProposal, UiEvent, Wakeup,
};
pub use policy::{Access, AgentPolicy, ConversationKind, DEFAULT_PORT};
pub use remote::{ListedTool, ToolSession};
pub use server::{ServerError, ServerHandle, start};
pub use settings::{
    load as load_policy, load_or_create_token, regenerate_token, save as save_policy,
};
pub use source::{
    BusySlot, CreatedMeeting, EncodedImage, FileInfo, ForwardedInfo, ImageInfo, ImageKind,
    LinkInfo, Meeting, MeetingDraft, MentionInfo, MessageExtras, PersonAvailability, QuoteInfo,
    ReactionInfo, SourceError, SourceFuture, TeamsSource, Transcript, TranscriptTurn,
};

#[derive(Clone, PartialEq, Eq)]
pub struct McpEndpoint {
    pub url: String,
    pub token: String,
}

impl std::fmt::Debug for McpEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpEndpoint")
            .field("url", &self.url)
            .field(
                "token",
                if self.token.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

impl Drop for McpEndpoint {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_mcp_endpoint_token() {
        let endpoint = McpEndpoint {
            url: "http://127.0.0.1:4242/mcp".into(),
            token: "hex-secret-token".into(),
        };
        let dbg = format!("{endpoint:?}");
        assert!(dbg.contains("127.0.0.1:4242"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("hex-secret-token"));
    }
}
