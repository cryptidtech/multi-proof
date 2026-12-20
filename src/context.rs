// SPDX-License-Identifier: Apache-2.0

//! The abstract evaluator of one Multiproof.
//!
//! [`Context` resolves the references of one
//! run and runs the instructions of the two transcripts of the container
//! in order, under the engine `E` of the run. The engine types bound the
//! run: the output of one run is `E::Output`, and the error of a
//! rejected instruction is `E::Error`.
//!
//! [`Context::resolve` maps a
//! reference name to its value, or reports that the name does not
//! resolve. [`Context::evaluate`
//! returns `Ok` when no instruction fails
//! with an error and no stack violation occurs. A stack violation is a
//! pop on an empty stack, the
//! [`StackError::Underflow` error,
//! or a push above the depth cap of
//! [`MAX_STACK_DEPTH`](multi_transcript::MAX_STACK_DEPTH), the
//! [`StackError::Overflow` error.
//!
//! A `Context` implementation stops with an error on an instruction that
//! the engine set of its container admits but that the run does not
//! carry. The interpreter matches the instruction type of the engine, so
//! the compiler finds an instruction the run does not handle.
//!
//! The `Context` decides the effect of a check result on the run, and
//! the run semantics of the plan hold for every engine: a plain check
//! that passes pushes a success value and stops the run, a plain check
//! that fails pushes a failure value and continues, a verify form that
//! fails stops the run with the verify-failed error, and a verify form
//! that passes pushes nothing. A run of a verifier transcript reads the
//! proof data its prover transcript made, and a prover run ends with the
//! `1..=E::MAX_PROOF_VALUES` values its prover transcript leaves. One of
//! the four
//! [`CryptoProvider`] calls with a `context`
//! parameter carries the 0-to-255-octet context the engine selects.
//!
//! The stack holds byte strings and check results. A `Context` may tag a
//! byte string, for example to mark a `squeeze` output as a challenge.
//! The `sign` and `prove_possession` instructions accept only a
//! challenge that the `squeeze` of the same run produced.
//!
//! # Examples
//!
//! ```
//! use multi_proof::context::Context;
//! use multi_proof::engine::FullSet;
//!
//! /// the run of the example: it resolves its references, and its
//! /// evaluate leaves the instruction match to the implementor
//! struct ExampleRun;
//!
//! impl Context<FullSet> for ExampleRun {
//!     type Name = String;
//!     type Value = Vec<u8>;
//!
//!     fn resolve(&self, name: &Self::Name) -> Option<Self::Value> {
//!         (name == "example").then(|| name.as_bytes().to_vec())
//!     }
//!
//!     fn evaluate(&mut self) -> Result<(), core::convert::Infallible> {
//!         Ok(())
//!     }
//! }
//!
//! let mut run = ExampleRun;
//! assert!(run.resolve(&"example".to_string()).is_some());
//! assert!(run.resolve(&"other".to_string()).is_none());
//! assert_eq!(run.evaluate(), Ok(()));
//! ```

use crate::engine::Engine;

/// The abstract evaluator of one run: the reference resolver and the
/// instruction runner of the two transcripts of one container, under the
/// engine `E`.
///
/// The engine types bound the run: `E::Output` is the output of one run,
/// and `E::Error` is the error of a rejected instruction. The container
/// user names its engine with the type parameter.
pub trait Context<E: Engine> {
    /// The reference name the container user defines.
    type Name;
    /// The value one reference name resolves to.
    type Value;

    /// Map a reference name to its value.
    ///
    /// `None` reports that the name does not resolve. A `push` of a
    /// reference with no value stops the run, and each engine states the
    /// result.
    fn resolve(&self, name: &Self::Name) -> Option<Self::Value>;

    /// Run the instructions of the transcript of the container in
    /// order.
    ///
    /// # Errors
    ///
    /// Returns `E::Error` for the first instruction that fails, for the
    /// first failed verify form, for a stack violation, and for the
    /// failures the run semantics of the engine state.
    fn evaluate(&mut self) -> Result<E::Output, E::Error>;
}

#[cfg(test)]
mod tests {
    use super::Context;
    use crate::engine::{Engine, FullSet};
    use multi_transcript::Instruction;

    /// a run engine of the tests: the output is the pass of the run,
    /// and the error is a static message
    struct ToyEngine;

    impl Engine for ToyEngine {
        type Instructions = Instruction;

        type Output = bool;

        type Error = &'static str;

        const MAX_PROOF_VALUES: usize = 1;
    }

    /// a mock context over one name, one value, and one bool run state
    struct MockContext {
        name: &'static str,
        running: bool,
    }

    impl Context<ToyEngine> for MockContext {
        type Name = &'static str;
        type Value = Vec<u8>;

        fn resolve(&self, name: &Self::Name) -> Option<Self::Value> {
            if *name == self.name {
                Some(vec![7u8])
            } else {
                None
            }
        }

        fn evaluate(&mut self) -> Result<bool, &'static str> {
            if self.running {
                Ok(true)
            } else {
                Err("the mock run stops")
            }
        }
    }

    /// a context of the default engine carries the unit output and the
    /// infallible error of the engine marker
    struct UnitContext;

    impl Context<FullSet> for UnitContext {
        type Name = &'static str;
        type Value = Vec<u8>;

        fn resolve(&self, _name: &Self::Name) -> Option<Self::Value> {
            None
        }

        fn evaluate(&mut self) -> Result<(), core::convert::Infallible> {
            Ok(())
        }
    }

    /// a hit resolves to the value, and a miss reports no resolve
    #[test]
    fn test_resolve_hit_and_miss() {
        let mock = MockContext {
            name: "proof",
            running: true,
        };
        assert!(mock.resolve(&"proof").is_some());
        assert!(mock.resolve(&"other").is_none());
    }

    /// the run state decides the pass or the fail of one evaluate, and
    /// the engine types carry the output and the error
    #[test]
    fn test_evaluate_pass_and_fail() {
        let mut pass = MockContext {
            name: "proof",
            running: true,
        };
        assert!(matches!(pass.evaluate(), Ok(true)));
        let mut fail = MockContext {
            name: "proof",
            running: false,
        };
        assert_eq!(fail.evaluate(), Err("the mock run stops"));
    }

    /// the default engine carries its run types into the context
    #[test]
    fn test_evaluate_of_the_default_engine() {
        let mut run = UnitContext;
        assert!(matches!(run.evaluate(), Ok(())));
    }
}
