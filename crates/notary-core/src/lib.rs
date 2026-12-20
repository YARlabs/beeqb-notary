pub mod c2sp;
pub mod envelope;
pub mod error;
pub mod jcs;
pub mod keys;
pub mod merkle;
pub mod types;
pub mod verify;

pub use error::CoreError;
pub use verify::{
    VerificationReport, WitnessPolicy, verify, verify_federated_receipt, verify_with_witnesses,
};
