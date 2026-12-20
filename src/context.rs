// SPDX-License-Identifier: Apache-2.0

//! The abstract evaluator of one Multiproof.
//!
//! [`Context` resolves the references of one
//! run and runs the instructions of the transcript of the container in
//! order. `M` is the concrete `Multiproof` type and `C` is the
//! `CryptoProvider` type, and the trait does not bound them.
//!
//! [`Context::resolve` maps a
//! reference name to its value, or reports that the name does not
//! resolve. [`Context::evaluate`
//! returns `Ok`
//! when no instruction fails with an error and no stack violation occurs. A
//! stack violation is a pop on an empty stack, the
//! [`StackError::Underflow` error,
//! or a push above the depth cap of
//! [`MAX_STACK_DEPTH`](multi_transcript::MAX_STACK_DEPTH), the
//! [`StackError::Overflow` error.
//!
//! A `Context` implementation stops with an error on an instruction that it
//! does not know.
//!
//! The `Context` decides the effect of a check result on the run. The
//! verify forms have fixed semantics: a failed verify form stops the run
//! with an error, and a passed verify form pushes nothing while the run
//! continues. The plain-check semantics belong to the context, and the
//! Provenance Logs Specification is the reference.
//!
//! The stack holds byte strings and check results. A `Context` may tag a
//! byte string, for example to mark a `squeeze` output as a challenge.
//! The `sign` operation accepts only a challenge that the `squeeze` of
//! the same run produced.
//!
//! # Examples
//!
//! ```
//! use multi_proof::context::Context;
//!
//! struct UnitRun {
//!     resolves: bool,
//!     passes: bool,
//! }
//!
//! impl Context<(), ()> for UnitRun {
//!     type Name = ();
//!     type Value = ();
//!     type Output = ();
//!     type Error = ();
//!
//!     fn resolve(&self, _name: &Self::Name) -> Option<Self::Value> {
//!         self.resolves.then_some(())
//!     }
//!
//!     fn evaluate(&mut self) -> Result<Self::Output, Self::Error> {
//!         if self.passes {
//!             Ok(())
//!         } else {
//!             Err(())
//!         }
//!     }
//! }
//!
//! let mut run = UnitRun {
//!     resolves: true,
//!     passes: true,
//! };
//! assert!(run.resolve(&()).is_some());
//! assert!(run.evaluate().is_ok());
//! ```

/// The abstract evaluator of one run: the reference resolver and the
/// instruction runner of one transcript.
///
/// `M` is the concrete [`Multiproof`](crate::Multiproof) type and `C` is
/// the [`CryptoProvider` type, and the
/// trait does not bound them.
pub trait Context<M, C> {
    /// The reference name the container user defines.
    type Name;
    /// The value one reference name resolves to.
    type Value;
    /// The output of one run of the transcript.
    type Output;
    /// The error of a rejected instruction in the run.
    type Error;

    /// Map a reference name to its value.
    ///
    /// `None` reports that the name does not resolve.
    fn resolve(&self, name: &Self::Name) -> Option<Self::Value>;

    /// Run the instructions of the transcript of the container in order.
    ///
    /// # Errors
    ///
    /// Returns an error of the implementor for the first instruction that
    /// fails, for the first failed verify form, for an unknown instruction,
    /// or for a stack violation.
    fn evaluate(&mut self) -> Result<Self::Output, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::Context;

    /// a mock context over one name, one value, and one bool run state
    struct MockContext {
        name: &'static str,
        running: bool,
    }

    impl Context<(), ()> for MockContext {
        type Name = &'static str;
        type Value = Vec<u8>;
        type Output = ();
        type Error = std::io::Error;

        fn resolve(&self, name: &Self::Name) -> Option<Self::Value> {
            if *name == self.name {
                Some(vec![7u8])
            } else {
                None
            }
        }

        fn evaluate(&mut self) -> Result<Self::Output, Self::Error> {
            if self.running {
                Ok(())
            } else {
                Err(std::io::Error::other("the mock run stops"))
            }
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

    /// the run state decides the pass or the fail of one evaluate
    #[test]
    fn test_evaluate_pass_and_fail() {
        let mut pass = MockContext {
            name: "proof",
            running: true,
        };
        assert!(matches!(pass.evaluate(), Ok(())));
        let mut fail = MockContext {
            name: "proof",
            running: false,
        };
        assert!(fail.evaluate().is_err());
    }
}
