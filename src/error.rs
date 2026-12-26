//! Error types for the ESPHome native API.
//!
//! The API distinguishes errors by *what a consumer would do differently* about
//! them rather than by where they occurred:
//!
//! - [`Error::Disconnected`] — the session ended. This is the normal way a
//!   connection terminates; most consumers treat it as informational, not a
//!   failure.
//! - [`FrameError::UnknownMessageType`] — a valid frame carrying a message type
//!   this build does not know (e.g. a newer ESPHome release). It is safe to skip
//!   and keep the connection alive; the read loop does exactly that internally.
//! - Every other [`FrameError`] / [`HandshakeError`] / [`Error::Io`] variant is a
//!   genuine fault that tears the connection down.
//!
//! The types are available without the `std` feature; only the variants that
//! carry a [`std::io`] type ([`Error::Io`], [`DisconnectReason::Reset`]) need it.

use alloc::string::String;
#[cfg(feature = "std")]
use std::io;

use thiserror::Error;

/// Top-level error returned by the ESPHome native API.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The connection ended. This is an expected lifecycle event, not
    /// necessarily a failure — inspect the [`DisconnectReason`] to decide.
    #[error("client disconnected ({0})")]
    Disconnected(DisconnectReason),

    /// A frame could not be turned into a message. The connection is no longer
    /// in a known state and is torn down.
    #[error(transparent)]
    Frame(#[from] FrameError),

    /// Connection establishment or the encryption handshake failed.
    #[error(transparent)]
    Handshake(#[from] HandshakeError),

    /// The API was misconfigured (for example, an encryption key that is not
    /// valid base64 or not 32 bytes long).
    #[error("invalid configuration: {0}")]
    Config(String),

    /// The connection has not finished its handshake yet, so no message can be
    /// sent. Only returned by [`crate::protocol::Protocol::send`].
    #[error("connection is not established yet")]
    NotEstablished,

    /// An unexpected I/O error that is not a normal disconnect.
    ///
    /// Only available with the `std` feature.
    #[cfg(feature = "std")]
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    /// The connection's background task terminated without reporting an
    /// outcome (for example, it panicked). The session is over, but nothing is
    /// known about how it ended.
    #[error("connection task terminated unexpectedly")]
    TaskFailed,
}

/// Why a connection ended.
///
/// Every variant is "expected" in the sense that a peer is always allowed to go
/// away; they are kept distinct so a consumer can log or react differently (for
/// example, treating [`DisconnectReason::Requested`] as fully graceful).
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// The stream reached end of file (the peer closed its side cleanly).
    #[error("end of stream")]
    Eof,

    /// The peer reset the connection abruptly (`ConnectionReset`, `BrokenPipe`,
    /// `ConnectionAborted`, …). Routine for clients such as Home Assistant.
    ///
    /// Only available with the `std` feature.
    #[cfg(feature = "std")]
    #[error("connection reset: {0:?}")]
    Reset(io::ErrorKind),

    /// The peer sent a `DisconnectRequest` and we completed the graceful
    /// disconnect handshake.
    #[error("disconnect requested by peer")]
    Requested,

    /// The write half of the connection stopped while the read half was still
    /// processing, so a reply could no longer be delivered.
    #[error("write side closed")]
    WriteClosed,
}

/// A frame arrived but could not be decoded into a [`crate::parser::ProtoMessage`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FrameError {
    /// A well-formed frame carrying a message type this build does not know.
    ///
    /// Safe to skip: the connection stays healthy. This is the forward-compat
    /// path for message types added by newer ESPHome versions.
    #[error("unknown message type {0}")]
    UnknownMessageType(u16),

    /// A recognized message type whose protobuf body failed to decode.
    #[error("failed to decode message type {message_type}")]
    Decode {
        /// The message type byte that failed to decode.
        message_type: u16,
    },

    /// AEAD decryption of an encrypted frame failed (tampered ciphertext or a
    /// desynchronized cipher).
    #[error("frame decryption failed")]
    Decrypt,

    /// The frame itself was malformed (bad length varint, wrong preamble byte,
    /// truncated payload, oversized frame, …).
    #[error("malformed frame: {0}")]
    Malformed(String),
}

/// Failures while establishing a connection or performing the encryption
/// handshake. All of these are returned before the read/write loops start.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HandshakeError {
    /// No bytes were received on a freshly accepted connection (for example, a
    /// port probe that connects and immediately closes).
    #[error("no data received")]
    NoData,

    /// The first byte was neither `0` (plaintext) nor `1` (encrypted).
    #[error("invalid marker byte {0}")]
    InvalidMarker(u8),

    /// The peer and this device disagree on transport encryption: one side
    /// offered plaintext while the other requires (or forbids) an encrypted
    /// connection. The contained string describes which side mismatched.
    #[error("encryption protocol mismatch: {0}")]
    EncryptionProtocolMismatch(&'static str),

    /// The peer sent a handshake frame that is too short to be valid.
    #[error("malformed handshake frame")]
    MalformedFrame,

    /// The noise handshake failed its MAC check (wrong encryption key).
    #[error("Handshake MAC failure")]
    MacFailure,

    /// The noise handshake produced a cryptographic error while building our
    /// response. Unexpected; indicates a protocol or state problem rather than a
    /// peer disconnect.
    #[error("handshake crypto failure: {0}")]
    Crypto(String),

    /// The peer went away mid-handshake, before it could complete.
    #[error("peer disconnected during handshake")]
    Aborted,
}
