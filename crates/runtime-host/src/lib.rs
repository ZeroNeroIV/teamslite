#![forbid(unsafe_code)]

//! Host-side IPC broker, origin allowlist policy, sandboxed worker launcher,
//! and `session::Transport` adapter for `teamslite-runtime`.

pub mod contract;
pub mod launcher;
pub mod policy;
pub mod protocol;
pub mod transport;

pub use contract::{RuntimeError, RuntimeTabHandle, SessionBrowserRuntime};
pub use launcher::RuntimeHost;
pub use policy::{InteractiveAuthState, OriginDecision, OriginPolicy};
pub use protocol::{
    FormSubmissionField, HostRequest, IpcFormField, IpcFormInfo, MAX_IPC_FRAME_BYTES,
    PROTOCOL_VERSION, PolicyCookie, SameSitePolicy, WorkerResponse, decode_frame, encode_frame,
};
pub use transport::RuntimeTransport;
