//! Accepting connections: listeners that keep the client's first packet, reading the first
//! bytes of a connection before any protocol takes over, and stream wrappers that count and
//! sample what passes through.

pub mod first;
pub mod kernel;
pub mod listen;
pub mod tap;

pub use first::{FirstBytes, FirstOutcome, Prefixed, Progress, read_first};
pub use kernel::ConnHandle;
pub use listen::bind;
pub use tap::{Tap, TapState};
