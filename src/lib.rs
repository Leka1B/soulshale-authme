//! `AuthMeReloaded` authentication plugin for Soulshale.

pub mod auth;
pub mod commands;
pub mod dialog;
pub mod events;
pub mod hash;
pub mod hooks;
pub mod limbo;
pub mod messages;
pub mod migrate;
pub mod model;
pub mod protection;
pub mod runtime;
pub mod session;
pub mod settings;
pub mod store;
pub mod teleport;
pub mod teleport_policy;
pub mod validation;

use std::sync::Arc;

use soulshale_plugin::Concurrent;
use soulshale_plugin::prelude::*;

use crate::runtime::Shared;

/// The plugin state: the shared state handed to every handler and command.
#[derive(Debug)]
pub struct AuthMe {
    shared: Arc<Shared>,
}

impl ConcurrentPlugin for AuthMe {
    fn load(load: &mut Load<Self, Concurrent>) -> Result<Self> {
        let shared = runtime::load(load)?;
        events::register(load, Arc::clone(&shared))?;
        commands::register(load, Arc::clone(&shared))?;
        Ok(Self { shared })
    }

    fn enable(&self, ctx: &Ctx<'_>) -> Result<()> {
        runtime::enable(&self.shared, ctx)
    }

    fn disable(&self, ctx: &Ctx<'_>) -> Result<()> {
        runtime::disable(&self.shared, ctx)
    }
}

soulshale_plugin::export_plugin!(concurrent AuthMe);
