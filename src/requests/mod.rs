//! HTTP requests inspector — data layer only.
//!
//! The GUI build wraps this in an egui window (`Inspector`); the
//! server build exposes the same parsed `Exchange`s over HTTP
//! (`GET /api/requests`) and renders bodies via [`data::Message::render`].
//! Secret masking (auth/cookie/password/token fields, URL userinfo)
//! is identical to the GUI.

pub mod data;

pub use data::{Exchange, Feed, Format, Message};
