// SPDX-License-Identifier: Apache-2.0

//! The bounded value stack of one run.
//!
//! [`Stack` holds the byte strings and the check
//! results that the instructions push and pop. The depth cap is
//! [`MAX_STACK_DEPTH`](multi_transcript::MAX_STACK_DEPTH), the cap of the
//! multi-transcript crate, and `push` is the only instruction that grows the
//! depth. The top of the stack is the right operand, so `swap` exchanges
//! the top two values and `over` copies the second value to the top.
//!
//! # Examples
//!
//! ```
//! use multi_proof::stack::{Stack, StackError};
//!
//! let mut run: Stack<u8> = Stack::new();
//! run.push(0).unwrap();
//! run.push(1).unwrap();
//! // the top of the stack is the right operand, and swap exchanges
//! // the top two values
//! run.swap().unwrap();
//! assert_eq!(run.pop().unwrap(), 0);
//! assert_eq!(run.pop().unwrap(), 1);
//! assert_eq!(run.pop().unwrap_err(), StackError::Underflow);
//! ```

use multi_transcript::MAX_STACK_DEPTH;

/// The errors of one [`Stack`].
///
/// The type follows the repository error conventions: `#[non_exhaustive]`
/// variants, structured payloads, `thiserror` displays, and a stable
/// `kind()` selector.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StackError {
    /// pop from an empty stack, or pop/dup/over/swap with too few values
    #[error("stack underflow")]
    Underflow,
    /// a push above the stack depth cap
    #[error("stack of {len} values exceeds depth cap {cap}")]
    Overflow {
        /// stack length at the rejected push
        len: usize,
        /// maximum stack depth of the cap
        cap: usize,
    },
}

impl StackError {
    /// Get the error kind as a string
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Underflow => "Underflow",
            Self::Overflow { .. } => "Overflow",
        }
    }
}

/// The bounded value stack of one run.
///
/// A pop on an empty stack rejects with [`StackError::Underflow`], and a
/// push above [`MAX_STACK_DEPTH`] values rejects with
/// [`StackError::Overflow`]. Every rejecting instruction leaves the stack
/// unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stack<V> {
    values: Vec<V>,
}

impl<V> Stack<V> {
    /// An empty stack.
    #[must_use]
    pub const fn new() -> Self {
        Self { values: Vec::new() }
    }

    /// Push one value on the stack.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Overflow`] with the stack length and the cap
    /// when the stack already holds [`MAX_STACK_DEPTH`] values.
    pub fn push(&mut self, value: V) -> Result<(), StackError> {
        if self.values.len() >= MAX_STACK_DEPTH {
            return Err(StackError::Overflow {
                len: self.values.len(),
                cap: MAX_STACK_DEPTH,
            });
        }
        self.values.push(value);
        Ok(())
    }

    /// Remove and return the top value.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Underflow`] when the stack is empty.
    pub fn pop(&mut self) -> Result<V, StackError> {
        self.values.pop().ok_or(StackError::Underflow)
    }

    /// Exchange the top two values: `a b -- b a`.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Underflow`] when the stack holds fewer than
    /// two values, and the stack stays unchanged.
    pub fn swap(&mut self) -> Result<(), StackError> {
        if self.values.len() < 2 {
            return Err(StackError::Underflow);
        }
        let len = self.values.len();
        self.values.swap(len - 1, len - 2);
        Ok(())
    }

    /// The top value, without removing it.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Underflow`] when the stack is empty.
    pub fn peek(&self) -> Result<&V, StackError> {
        self.values.last().ok_or(StackError::Underflow)
    }

    /// The number of values on the stack.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the stack is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// The copy instructions: `dup` and `over` copy values, so the value is
/// `Clone`.
impl<V: Clone> Stack<V> {
    /// Copy the top value onto the stack: `v -- v v`.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Underflow`] when the stack is empty, and
    /// [`StackError::Overflow`] when the copy pushes above the depth cap.
    pub fn dup(&mut self) -> Result<(), StackError> {
        let top = self.peek()?.clone();
        self.push(top)
    }

    /// Copy the second value to the top: `a b -- a b a`.
    ///
    /// # Errors
    ///
    /// Returns [`StackError::Underflow`] when the stack holds fewer than
    /// two values, and [`StackError::Overflow`] when the copy pushes
    /// above the depth cap.
    pub fn over(&mut self) -> Result<(), StackError> {
        if self.values.len() < 2 {
            return Err(StackError::Underflow);
        }
        let len = self.values.len();
        let copy = self.values[len - 2].clone();
        self.push(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::{Stack, StackError};
    use multi_transcript::MAX_STACK_DEPTH;

    /// a stack at the depth cap, filled with its index as the value
    fn full() -> Stack<usize> {
        let mut run: Stack<usize> = Stack::new();
        for value in 0..MAX_STACK_DEPTH {
            run.push(value).unwrap();
        }
        run
    }

    /// push and pop round trip the pushed values in reverse order
    #[test]
    fn test_push_pop_round_trip() {
        let mut run: Stack<usize> = Stack::new();
        for value in 0..8usize {
            run.push(value * 11).unwrap();
        }
        assert_eq!(run.len(), 8);
        for value in (0..8usize).rev() {
            assert_eq!(run.pop().unwrap(), value * 11);
        }
        assert!(run.is_empty());
    }

    /// pop, peek, and dup on an empty stack underflow
    #[test]
    fn test_underflow_on_empty() {
        let mut run: Stack<usize> = Stack::new();
        assert!(matches!(run.pop().unwrap_err(), StackError::Underflow));
        assert_eq!(run.pop().unwrap_err().kind(), "Underflow");
        assert_eq!(run.peek().unwrap_err().kind(), "Underflow");
        assert_eq!(run.dup().unwrap_err().kind(), "Underflow");
    }

    /// over and swap need two values, and a rejecting instruction keeps the
    /// one-value stack unchanged
    #[test]
    fn test_underflow_below_operand_counts() {
        let mut run: Stack<usize> = Stack::new();
        run.push(7).unwrap();
        assert!(matches!(run.over().unwrap_err(), StackError::Underflow));
        assert!(matches!(run.swap().unwrap_err(), StackError::Underflow));
        assert_eq!(run.len(), 1);
        assert_eq!(run.pop().unwrap(), 7);
        assert!(run.is_empty());
    }

    /// a push above the depth cap overflows with the stack length and the
    /// cap, and the stack stays at the cap
    #[test]
    fn test_overflow_at_cap() {
        let mut run = full();
        assert_eq!(run.len(), MAX_STACK_DEPTH);
        let err = run.push(MAX_STACK_DEPTH).unwrap_err();
        assert!(matches!(err, StackError::Overflow { len: 256, cap: 256 }));
        assert_eq!(err.kind(), "Overflow");
        assert_eq!(run.len(), MAX_STACK_DEPTH);
        assert_eq!(run.pop().unwrap(), MAX_STACK_DEPTH - 1);
    }

    /// dup and over at the cap overflow through their copy push
    #[test]
    fn test_overflow_through_dup_and_over() {
        let mut run = full();
        assert_eq!(run.dup().unwrap_err().kind(), "Overflow");
        assert_eq!(run.over().unwrap_err().kind(), "Overflow");
        assert_eq!(run.len(), MAX_STACK_DEPTH);
    }

    /// swap, dup, and over put the values of the instruction table on the
    /// stack, and the top of the stack is the right operand
    #[test]
    fn test_swap_dup_over_semantics() {
        let mut run: Stack<usize> = Stack::new();
        run.push(1).unwrap();
        run.push(2).unwrap();
        run.swap().unwrap();
        assert_eq!(run.pop().unwrap(), 1);
        assert_eq!(run.pop().unwrap(), 2);

        let mut run: Stack<usize> = Stack::new();
        run.push(3).unwrap();
        run.dup().unwrap();
        assert_eq!(run.len(), 2);
        assert_eq!(run.pop().unwrap(), 3);
        assert_eq!(run.pop().unwrap(), 3);

        let mut run: Stack<usize> = Stack::new();
        run.push(4).unwrap();
        run.push(5).unwrap();
        run.over().unwrap();
        assert_eq!(run.len(), 3);
        assert_eq!(run.pop().unwrap(), 4);
        assert_eq!(run.pop().unwrap(), 5);
        assert_eq!(run.pop().unwrap(), 4);
    }

    /// peek reads the top value without consuming it, and len and
    /// is_empty track the push and pop steps
    #[test]
    fn test_len_is_empty_peek() {
        let mut run: Stack<usize> = Stack::new();
        assert!(run.is_empty());
        assert_eq!(run.len(), 0);
        run.push(9).unwrap();
        assert!(!run.is_empty());
        assert_eq!(run.len(), 1);
        assert_eq!(run.peek().unwrap(), &9);
        assert_eq!(run.len(), 1);
        run.pop().unwrap();
        assert!(run.is_empty());
    }

    /// the error kind strings of the two variants
    #[test]
    fn test_kind_strings() {
        assert_eq!(StackError::Underflow.kind(), "Underflow");
        assert_eq!(StackError::Overflow { len: 1, cap: 2 }.kind(), "Overflow");
    }
}
