//! Event registration and handlers (slice 2A).

use std::sync::Arc;

use soulshale_plugin::Concurrent;
use soulshale_plugin::prelude::*;

use crate::runtime::Shared;

pub fn register<P>(_load: &mut Load<P, Concurrent>, _shared: Arc<Shared>) -> Result<()>
where
    P: Send + Sync + 'static,
{
    Ok(())
}
