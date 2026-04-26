pub mod authorize;
pub mod metadata;
pub mod register;
pub mod resource;
pub mod token;

pub(super) const MAX_CONTROL_PLANE_BODY_BYTES: usize = 1024 * 1024;
