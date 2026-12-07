// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Blocknil patch: bLIP-36 on-the-fly funding, the provider's side (stage D of infra
//! `docs/notes/specs-move-small-steps.md`; design: infra `docs/notes/blip36-stage-d-design.md`).
//!
//! A new module beside `held_payments`, not a regrouping of it: a customer whose node didn't set
//! bLIP-36's feature bit is served by `held_payments` exactly as before.

#[allow(dead_code)] // Used from bLIP-36 2/8 on.
pub(crate) mod msgs;
