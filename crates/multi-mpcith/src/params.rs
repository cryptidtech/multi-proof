// SPDX-License-Identifier: Apache-2.0

//! Engine repetition parameters and the soundness gate.
//!
//! The engine runs `M` Fiat-Shamir repetitions with `N` simulated MPC
//! parties each and opens `tau` of them as checked challenges. A
//! parameter set is valid only when the repetition structure is inside
//! the engine contract and the KKW winning-probability bound clears the
//! `2^-128` soundness target with a small numerical margin.
//!
//! The bound evaluates, in log2, the incremental expression of the KKW
//! design:
//!
//! ```text
//! log2(eps_v) = A_v - A_tau - v * log2(N)
//! A_v = sum_{i in 1..=v} log2((M - tau + i) / i)
//! ```
//!
//! maximized over `v` in `0..=tau`. The peak of the default parameter
//! set is `-128.1232`, so the default sits about 0.12 bits inside the
//! target. The tests pin the peak values of the evaluated reference
//! parameter sets.

use crate::error::Error;

/// log2 soundness target of every valid parameter set
const SOUNDNESS_TARGET: f64 = -128.0;

/// numerical slack of the soundness comparison
const SOUNDNESS_MARGIN: f64 = 1e-9;

/// repetition structure of the KKW18 engine
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KkwParams {
    /// simulated MPC parties per repetition, `N`
    pub parties: u8,
    /// Fiat-Shamir repetitions, `M`
    pub instances: u16,
    /// opened and checked repetitions, `tau`
    pub checked: u16,
}

impl KkwParams {
    /// raw parameters without validation
    #[must_use]
    pub const fn new(parties: u8, instances: u16, checked: u16) -> Self {
        Self {
            parties,
            instances,
            checked,
        }
    }

    /// the Picnic3 Level 1 parameter set
    ///
    /// The soundness bound of the set is `-128.1232`, which clears the
    /// target.
    #[must_use]
    pub const fn picnic3_l1() -> Self {
        Self {
            parties: 16,
            instances: 250,
            checked: 36,
        }
    }

    /// validate the repetition structure and the soundness gate
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidParams`] when the repetition structure is
    /// outside the engine contract (fewer than two parties, no checked
    /// repetition, or fewer unchecked than checked repetitions) or when
    /// the soundness bound misses the `2^-128` target.
    pub fn validate(&self) -> Result<(), Error> {
        if self.parties < 2 {
            return Err(Error::InvalidParams(
                "an MPC simulation needs at least two parties",
            ));
        }
        if self.checked == 0 {
            return Err(Error::InvalidParams(
                "at least one repetition must be checked",
            ));
        }
        if u32::from(self.checked).saturating_mul(2) > u32::from(self.instances) {
            return Err(Error::InvalidParams(
                "unchecked repetitions are fewer than checked repetitions",
            ));
        }
        if self.soundness_log2() > SOUNDNESS_TARGET - SOUNDNESS_MARGIN {
            return Err(Error::InvalidParams(
                "the soundness bound of the parameter set misses the 2^-128 target",
            ));
        }
        Ok(())
    }

    /// peak log2 winning probability over all checked-repetition guesses
    pub(crate) fn soundness_log2(self) -> f64 {
        let tau = u32::from(self.checked);
        let unchecked = f64::from(self.instances) - f64::from(self.checked);
        let log_parties = f64::from(self.parties).log2();
        let terms: Vec<f64> = (1..=tau)
            .map(|i| ((unchecked + f64::from(i)) / f64::from(i)).log2())
            .collect();
        let a_tau: f64 = terms.iter().sum();
        let mut a_v = 0.0_f64;
        let mut peak = -a_tau;
        for (i, term) in (1..=tau).zip(&terms) {
            a_v += term;
            let eps = f64::from(i).mul_add(-log_parties, a_v - a_tau);
            if eps > peak {
                peak = eps;
            }
        }
        peak
    }
}

#[cfg(test)]
mod tests {
    use super::KkwParams;
    use crate::error::Error;

    /// reference parameter sets: parties, instances, checked, the pinned
    /// peak of the bound in log2, and whether the set validates
    const ANCHORS: [(u8, u16, u16, f64, bool); 9] = [
        (16, 250, 36, -128.1232, true),
        (16, 250, 35, -125.4539, false),
        (16, 237, 36, -126.2914, false),
        (16, 200, 36, -119.9861, false),
        (4, 250, 36, -72.0, false),
        (16, 252, 36, -128.3873, true),
        (16, 250, 37, -130.7466, true),
        (16, 250, 38, -133.3252, true),
        (16, 352, 33, -128.0017, true),
    ];

    #[test]
    fn test_reference_anchors_match_the_bound() {
        for (parties, instances, checked, expected, valid) in ANCHORS {
            let params = KkwParams::new(parties, instances, checked);
            let peak = params.soundness_log2();
            assert!(
                (peak - expected).abs() < 5e-5,
                "({parties},{instances},{checked}) peak {peak} does not match {expected}"
            );
            assert_eq!(
                params.validate().is_ok(),
                valid,
                "validity of ({parties},{instances},{checked})"
            );
        }
    }

    #[test]
    fn test_default_parameters_validate() {
        assert_eq!(KkwParams::picnic3_l1(), KkwParams::new(16, 250, 36));
        KkwParams::picnic3_l1()
            .validate()
            .expect("default parameters are valid");
    }

    #[test]
    fn test_structural_rejections() {
        let few_parties = KkwParams::new(1, 250, 36);
        assert!(matches!(
            few_parties.validate(),
            Err(Error::InvalidParams(_))
        ));
        let no_checked = KkwParams::new(16, 250, 0);
        assert!(matches!(
            no_checked.validate(),
            Err(Error::InvalidParams(_))
        ));
        let too_many_checked = KkwParams::new(16, 250, 126);
        assert!(matches!(
            too_many_checked.validate(),
            Err(Error::InvalidParams(_))
        ));
        // structurally valid, but the gate rejects the unsound small set
        let unsound = KkwParams::new(2, 2, 1);
        assert!(matches!(unsound.validate(), Err(Error::InvalidParams(_))));
    }
}
