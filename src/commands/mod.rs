//! Command registration and handlers (slice 2B).

use std::sync::Arc;

use soulshale_plugin::Concurrent;
use soulshale_plugin::prelude::*;

use crate::runtime::Shared;

pub mod admin;
pub mod help;
pub mod player;

pub fn register<P>(_load: &mut Load<P, Concurrent>, _shared: Arc<Shared>) -> Result<()>
where
    P: Send + Sync + 'static,
{
    Ok(())
}
