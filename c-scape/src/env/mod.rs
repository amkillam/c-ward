pub(crate) mod get;
#[cfg_attr(feature = "threadsafe-setenv", path = "set_thread.rs")]
pub(crate) mod set;

pub(crate) use set::{environ, load_environ};
