// SPDX-License-Identifier: Apache-2.0

//! The circuit material of the mpcith proof family.
//!
//! The multi-mpcith engine proves Boolean circuits. The family layer names
//! what a run proves with a typed descriptor: [`CircuitSteps`] carries the
//! ordered circuit steps the verification runs and the parameter-set
//! material the run consumes, per the circuit-trait rule of the family.
//! The descriptor rides the verifier-side family material, and its
//! `circuit` accessor reconstructs the circuit view the engine installs
//! and verifies over.
//!
//! The descriptor carries the engine's wire contract verbatim: the input
//! wires occupy `0..num_inputs`, and gate `j` appends the output wire
//! `num_inputs + j`, so the gate slice is a topologically ordered DAG.
//! The engine validates the shape of a circuit when a run installs it;
//! the descriptor captures the steps it names.
//!
//! ## Wire form
//!
//! ```text
//! material = Varuint(1)                    // framing version, only 1 defined
//!          | Varuint(params.parties)
//!          | Varuint(params.instances)
//!          | Varuint(params.checked)
//!          | Varuint(num_inputs)
//!          | Varuint(gate count)
//!          | gate*                         // in order
//!          | Varuint(output wire count)
//!          | Varuint(output wire)*
//! gate    = Varuint(tag) | Varuint(arg)*
//! ```
//!
//! Gate tags: 0 `Xor{a,b}`, 1 `And{a,b}`, 2 `Not{a}`, 3 `Const(c as
//! 0/1)`, 4 `XorConst{a, c as 0/1}`. Wire indices and the constant bit
//! carry as plain varuints.
//!
//! ## Digest rule
//!
//! The digest over the canonical material is SHA2-256 under the `fips`
//! feature and blake3 otherwise; both are 32 octets. [`CircuitSteps::check`]
//! recomputes the digest over the material and compares it with the digest
//! the descriptor carries, so a pair whose bytes and digest disagree
//! rejects. [`CircuitSteps::decode`] applies the same rule in one step: it
//! accepts only input octets that are the canonical form of the content
//! they parse to, so a non-canonical framing fails closed at decode.
//!
//! ## Verifier payload framing
//!
//! The mpcith verifier container's family payload frames the challenge
//! program and the circuit material:
//!
//! ```text
//! payload = Varbytes(program wire bytes) | Varbytes(steps material)
//! ```
//!
//! The framing parses strictly: both fields are mandatory, the program
//! must decode, the material must decode as a canonical descriptor, and
//! trailing octets reject.

use crate::{Error, MultiproofError};
use multi_mpcith::{Circuit, Gate, KkwParams};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::Program;
use multi_util::{Varbytes, Varuint};

/// the framing version of the material wire form
///
/// The version field carries 1; no other value is defined, and a material
/// carrying another value rejects at decode.
const FRAMING_VERSION: u64 = 1;

/// the local decode cap on the gate count of one descriptor
///
/// The engine's own gate cap is [`multi_mpcith::CAP_GATES`] (`1 << 20`), and
/// the engine install stays the authoritative shape check. The decode cap
/// sits above it on purpose: the wire form stays stable across engine
/// point releases, while the cap still bounds the work a crafted gate
/// count can force at decode.
const CAP_GATES: u64 = 2u64 << 20;

/// the octet length of the circuit-steps digest
const DIGEST_LEN: usize = 32;

/// the digest codec of the material: SHA2-256 under the `fips` feature
/// and blake3 otherwise, both fixed at [`DIGEST_LEN`] octets
#[cfg(feature = "fips")]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Sha2256;
#[cfg(not(feature = "fips"))]
const DIGEST_CODEC: multi_codec::Codec = multi_codec::Codec::Blake3;

/// the typed circuit-steps descriptor of the mpcith family
///
/// The descriptor carries the canonical material bytes of one ordered
/// circuit-steps capture and the 32-octet digest over them.
/// [`CircuitSteps::new`] captures a circuit and a parameter set,
/// [`CircuitSteps::decode`] parses the canonical material form, and
/// [`CircuitSteps::circuit`] reconstructs the circuit view the engine
/// installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitSteps {
    /// the canonical wire bytes of the captured steps and parameters
    material: Vec<u8>,
    /// the 32-octet digest over the canonical material
    digest: [u8; 32],
}

impl CircuitSteps {
    /// capture the circuit steps and the parameter set of one run
    ///
    /// The capture records the input wire count, the ordered gate list,
    /// and the output wire indices beside the parameter set, builds the
    /// canonical material, and computes its digest. The capture calls
    /// nothing of the engine: the engine validates the shape of a circuit
    /// at install time, and the capture mirrors the engine's install rule
    /// for the one check the descriptor owns — a circuit with no AND gate
    /// names no soundness leverage over the challenge game and rejects
    /// here.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidProofPayload`] when the circuit
    /// carries no AND gate or carries a gate the descriptor does not
    /// encode, and the transparent multi-hash error of a failed digest
    /// build.
    pub fn new(circuit: &dyn Circuit, params: KkwParams) -> Result<Self, Error> {
        let gates = circuit.gates().to_vec();
        if !gates.iter().any(|gate| matches!(gate, Gate::And { .. })) {
            return Err(MultiproofError::InvalidProofPayload(
                "the circuit steps carry no and gate",
            )
            .into());
        }
        let material =
            build_material(params, circuit.num_inputs(), &gates, circuit.output_wires())?;
        let digest = material_digest(&material)?;
        Ok(Self { material, digest })
    }

    /// recompute the digest over the material and compare
    ///
    /// The pin rule of the descriptor pair: the recomputed digest over the
    /// canonical material must equal the digest the descriptor carries, so
    /// a pair whose bytes and digest disagree rejects.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidProofPayload`] on a digest
    /// mismatch, and the transparent multi-hash error of a failed digest
    /// build.
    pub fn check(&self) -> Result<(), Error> {
        if material_digest(&self.material)? == self.digest {
            Ok(())
        } else {
            Err(MultiproofError::InvalidProofPayload(
                "the circuit steps digest does not match its material",
            )
            .into())
        }
    }

    /// parse the canonical material form into a descriptor
    ///
    /// The parse rejects an empty input, a truncated or malformed varuint,
    /// an unknown framing version, a parameter outside its field range, an
    /// input count outside the u32 range, a gate count above the engine
    /// gate cap, an unknown gate tag, an output wire outside the wire
    /// space, trailing bytes, and a gate list without an AND gate. The
    /// constant bit of a `Const` and `XorConst` gate carries as 0 or 1.
    ///
    /// The decode is fail closed in one step: the varuint parse accepts
    /// only the minimal form, and the digest rule recomputes the digest
    /// over the canonical re-encoding of the parsed content and rejects
    /// when the input octets do not carry exactly that form — a constant
    /// argument above 1 names the same content non-canonically and rejects
    /// here. Only the canonical material of the parsed descriptor returns.
    ///
    /// # Errors
    ///
    /// Reports [`MultiproofError::InvalidProofPayload`] for every rule
    /// above and for a digest mismatch, and the transparent multi-hash
    /// error of a failed digest build.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let parts = parse_steps(bytes)?;
        let material = build_material(parts.params, parts.inputs, &parts.gates, &parts.outputs)?;
        let digest = material_digest(&material)?;
        if material_digest(bytes)? != digest {
            return Err(MultiproofError::InvalidProofPayload(
                "the circuit steps digest does not match its material",
            )
            .into());
        }
        Ok(Self { material, digest })
    }

    /// the canonical material bytes
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.material
    }

    /// the digest over the canonical material
    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// the captured parameter set
    ///
    /// The accessor re-derives the parameters from the canonical material,
    /// which both constructors carry in canonical form.
    #[must_use]
    pub fn params(&self) -> KkwParams {
        self.capture()
            .expect("the material of a constructed circuit-steps descriptor always decodes")
            .params
    }

    /// reconstruct the circuit view the engine installs and verifies over
    ///
    /// The accessor re-derives the captured circuit from the canonical
    /// material: the private [`StepsCircuit`] view over the decoded gate
    /// list, the input wire count, and the output wire indices.
    #[must_use]
    pub fn circuit(&self) -> Box<dyn Circuit> {
        let parts = self
            .capture()
            .expect("the material of a constructed circuit-steps descriptor always decodes");
        Box::new(StepsCircuit {
            inputs: parts.inputs,
            gates: parts.gates,
            outputs: parts.outputs,
        })
    }

    /// parse the descriptor's own material
    fn capture(&self) -> Result<StepsParts, Error> {
        parse_steps(&self.material)
    }
}

/// the circuit view of one captured descriptor
///
/// The view carries the captured wire counts and the decoded gate list;
/// `clone_box` clones the view, as the engine's boxed-circuit contract
/// requires. The engine validates the shape of the view at install time.
#[derive(Debug, Clone)]
struct StepsCircuit {
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

impl Circuit for StepsCircuit {
    fn num_inputs(&self) -> u32 {
        self.inputs
    }

    fn gates(&self) -> &[Gate] {
        &self.gates
    }

    fn output_wires(&self) -> &[u32] {
        &self.outputs
    }

    fn clone_box(&self) -> Box<dyn Circuit> {
        Box::new(self.clone())
    }
}

/// the parsed content of one material form
struct StepsParts {
    params: KkwParams,
    inputs: u32,
    gates: Vec<Gate>,
    outputs: Vec<u32>,
}

/// parse one material form into its captured content
///
/// The rules of the parse follow the wire form: the framing version, the
/// three parameter fields, the input and gate counts, the ordered gate
/// list, and the output wire list. The parse stays free of engine calls —
/// the shape contract is the engine install's, and the parse enforces the
/// descriptor-surface rules the family layer owns.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] for every parse rule
/// of [`CircuitSteps::decode`] except the digest rule.
fn parse_steps(bytes: &[u8]) -> Result<StepsParts, Error> {
    if bytes.is_empty() {
        return Err(
            MultiproofError::InvalidProofPayload("the circuit steps material is empty").into(),
        );
    }
    let (version, rest) = decode_varu64(bytes)?;
    if version != FRAMING_VERSION {
        return Err(MultiproofError::InvalidProofPayload(
            "the circuit steps material carries an unknown framing version",
        )
        .into());
    }
    let (parties, rest) = decode_varu64(rest)?;
    let (instances, rest) = decode_varu64(rest)?;
    let (checked, rest) = decode_varu64(rest)?;
    let params = params_from_wire(parties, instances, checked)?;
    let (inputs_raw, rest) = decode_varu64(rest)?;
    let inputs = u32::try_from(inputs_raw).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the circuit steps material carries an input count outside the u32 range",
        )
    })?;
    let (gate_count, rest) = decode_varu64(rest)?;
    if gate_count > CAP_GATES {
        return Err(MultiproofError::InvalidProofPayload(
            "the circuit steps material carries a gate count above the engine gate cap",
        )
        .into());
    }
    // a successful gate parse consumes at least two octets, so the loop
    // ends on the first truncated gate and never allocates past the input
    let mut gates = Vec::new();
    let mut cursor = rest;
    for _ in 0..gate_count {
        let (tag, next) = decode_varu64(cursor)?;
        let (gate, next) = decode_gate(tag, next)?;
        gates.push(gate);
        cursor = next;
    }
    let (output_count, rest) = decode_varu64(cursor)?;
    // the counts fit u64 and stay inside the caps, so the wire-space total
    // cannot overflow
    let wire_total = u64::from(inputs) + gate_count;
    let mut outputs = Vec::new();
    cursor = rest;
    for _ in 0..output_count {
        let (wire, next) = decode_varu64(cursor)?;
        let wire = match u32::try_from(wire) {
            Ok(value) if u64::from(value) < wire_total => value,
            _ => {
                return Err(MultiproofError::InvalidProofPayload(
                    "the circuit steps carry an output wire outside the wire space",
                )
                .into());
            }
        };
        outputs.push(wire);
        cursor = next;
    }
    if !cursor.is_empty() {
        return Err(MultiproofError::InvalidProofPayload(
            "the circuit steps material carries trailing bytes",
        )
        .into());
    }
    if !gates.iter().any(|gate| matches!(gate, Gate::And { .. })) {
        return Err(
            MultiproofError::InvalidProofPayload("the circuit steps carry no and gate").into(),
        );
    }
    Ok(StepsParts {
        params,
        inputs,
        gates,
        outputs,
    })
}

/// decode one gate tag and its arguments
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] for an unknown gate
/// tag, for a truncated argument list, and for a wire argument outside
/// the u32 range.
fn decode_gate(tag: u64, args: &[u8]) -> Result<(Gate, &[u8]), Error> {
    match tag {
        0 => {
            let (a, args) = decode_wire_arg(args)?;
            let (b, args) = decode_wire_arg(args)?;
            Ok((Gate::Xor { a, b }, args))
        }
        1 => {
            let (a, args) = decode_wire_arg(args)?;
            let (b, args) = decode_wire_arg(args)?;
            Ok((Gate::And { a, b }, args))
        }
        2 => {
            let (a, args) = decode_wire_arg(args)?;
            Ok((Gate::Not { a }, args))
        }
        3 => {
            let (c, args) = decode_bit_arg(args)?;
            Ok((Gate::Const(c), args))
        }
        4 => {
            let (a, args) = decode_wire_arg(args)?;
            let (c, args) = decode_bit_arg(args)?;
            Ok((Gate::XorConst { a, c }, args))
        }
        _ => Err(MultiproofError::InvalidProofPayload(
            "the circuit steps carry an unknown gate tag",
        )
        .into()),
    }
}

/// decode one wire argument of the gate wire form
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the input ends
/// inside the argument or the argument does not fit the u32 range.
fn decode_wire_arg(args: &[u8]) -> Result<(u32, &[u8]), Error> {
    let (raw, rest) = decode_varu64(args)?;
    let wire = u32::try_from(raw).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the circuit steps carry a gate argument outside the u32 range",
        )
    })?;
    Ok((wire, rest))
}

/// decode one constant-bit argument of the gate wire form
///
/// The canonical bit carries as 0 or 1; a larger value names the same
/// gate non-canonically and rejects through the digest rule of
/// [`CircuitSteps::decode`].
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the input ends
/// inside the argument.
fn decode_bit_arg(args: &[u8]) -> Result<(bool, &[u8]), Error> {
    let (raw, rest) = decode_varu64(args)?;
    Ok((raw != 0, rest))
}

/// reassemble the parameter set from its wire values
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when a parameter
/// field value does not fit its field range.
fn params_from_wire(parties: u64, instances: u64, checked: u64) -> Result<KkwParams, Error> {
    let detail = || {
        MultiproofError::InvalidProofPayload(
            "the circuit steps material carries a parameter outside its field range",
        )
    };
    let params = KkwParams::new(
        u8::try_from(parties).map_err(|_| detail())?,
        u16::try_from(instances).map_err(|_| detail())?,
        u16::try_from(checked).map_err(|_| detail())?,
    );
    Ok(params)
}

/// append one varuint field of the material wire form
fn push_varuint(material: &mut Vec<u8>, value: u64) {
    material.extend_from_slice(&Vec::from(Varuint(value)));
}

/// build the canonical material over a captured content
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the gate set
/// carries a gate the descriptor does not encode.
fn build_material(
    params: KkwParams,
    inputs: u32,
    gates: &[Gate],
    outputs: &[u32],
) -> Result<Vec<u8>, Error> {
    let mut material = Vec::new();
    push_varuint(&mut material, FRAMING_VERSION);
    push_varuint(&mut material, u64::from(params.parties));
    push_varuint(&mut material, u64::from(params.instances));
    push_varuint(&mut material, u64::from(params.checked));
    push_varuint(&mut material, u64::from(inputs));
    push_varuint(&mut material, gates.len() as u64);
    for gate in gates {
        match *gate {
            Gate::Xor { a, b } => {
                push_varuint(&mut material, 0);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(b));
            }
            Gate::And { a, b } => {
                push_varuint(&mut material, 1);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(b));
            }
            Gate::Not { a } => {
                push_varuint(&mut material, 2);
                push_varuint(&mut material, u64::from(a));
            }
            Gate::Const(c) => {
                push_varuint(&mut material, 3);
                push_varuint(&mut material, u64::from(c));
            }
            Gate::XorConst { a, c } => {
                push_varuint(&mut material, 4);
                push_varuint(&mut material, u64::from(a));
                push_varuint(&mut material, u64::from(c));
            }
            // the engine gate set is non-exhaustive: a future variant has
            // no canonical tag yet and cannot ride the material
            _ => {
                return Err(MultiproofError::InvalidProofPayload(
                    "the circuit steps carry a gate the descriptor does not encode",
                )
                .into());
            }
        }
    }
    push_varuint(&mut material, outputs.len() as u64);
    for wire in outputs {
        push_varuint(&mut material, u64::from(*wire));
    }
    Ok(material)
}

/// decode one varuint field of the material wire form
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the input ends
/// inside the field or the field does not carry the minimal form.
fn decode_varu64(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let (value, rest) = Varuint::<u64>::try_decode_from(bytes).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the circuit steps material carries a truncated or malformed varuint",
        )
    })?;
    Ok((value.to_inner(), rest))
}

/// digest the material octets
///
/// The digest follows the program-digest convention of the stack:
/// SHA2-256 under the `fips` feature and blake3 otherwise, both exactly
/// 32 octets, computed through the multi-hash builder.
///
/// # Errors
///
/// Returns the transparent multi-hash error of a failed digest build, and
/// reports a compute failure when the digest does not come out exactly 32
/// octets.
fn material_digest(bytes: &[u8]) -> Result<[u8; DIGEST_LEN], Error> {
    let mut builder = multi_hash::Builder::new(DIGEST_CODEC)?;
    builder.update(bytes);
    builder.output_len(DIGEST_LEN);
    let digest = builder.try_build()?.as_ref().to_vec();
    <[u8; DIGEST_LEN]>::try_from(digest.as_slice()).map_err(|_| {
        Error::from(multi_hash::Error::hash_compute_failed(
            DIGEST_CODEC,
            "the circuit steps digest is not exactly 32 octets",
        ))
    })
}

/// frame the mpcith verifier payload over a program and a descriptor
///
/// The framing pins the family payload of the verifier side:
/// `Varbytes(program wire bytes) || Varbytes(steps material)`, in that
/// order. The prover and verifier sides frame and parse the same two
/// fields, so one program and one circuit material ride every run.
#[must_use]
pub fn encode_verifier_payload(
    program: &multi_transcript::Program,
    steps: &CircuitSteps,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&Varbytes::new(program.encode()).encode_into());
    out.extend_from_slice(&Varbytes::new(steps.material.clone()).encode_into());
    out
}

/// parse the mpcith verifier payload into its program and descriptor
///
/// The parse consumes both varbytes fields in framing order, decodes the
/// program against its container rules, and decodes the circuit-steps
/// field as a canonical descriptor. Trailing octets reject.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the payload
/// carries a malformed program field, a malformed circuit-steps field, a
/// program that does not decode, trailing bytes, or a circuit-steps field
/// that does not decode as a canonical descriptor, and the errors of
/// [`CircuitSteps::decode`].
pub fn decode_verifier_payload(
    bytes: &[u8],
) -> Result<(multi_transcript::Program, CircuitSteps), Error> {
    let (program_bytes, rest) = Varbytes::try_decode_from(bytes).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the mpcith verifier payload carries a malformed program field",
        )
    })?;
    let (material, rest) = Varbytes::try_decode_from(rest).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the mpcith verifier payload carries a malformed circuit-steps field",
        )
    })?;
    if !rest.is_empty() {
        return Err(MultiproofError::InvalidProofPayload(
            "the mpcith verifier payload carries trailing bytes",
        )
        .into());
    }
    let program = Program::decode(program_bytes.as_bytes()).map_err(|_| {
        MultiproofError::InvalidProofPayload(
            "the mpcith verifier payload carries a program that does not decode",
        )
    })?;
    let steps = CircuitSteps::decode(material.as_bytes())?;
    Ok((program, steps))
}

/// the statement bits the engine's circuit relation consumes
///
/// The statement's public-key attribute carries the exact octets the
/// circuit's output side presents: a built-in KEM suite proves the
/// published key through the key-generation relation, and a site-local
/// system that adopts the relation proves the key octets it carries. The
/// octets unpack LSB-first within each octet — `bits[k]` is bit `k % 8`
/// of octet `k / 8` — which is the suite-layer packing convention, and
/// the engine packs its tape octets the same way. The full attribute
/// octet stream unpacks, and the engine rejects a bit count outside its
/// output range when the run installs and verifies, so this rule applies
/// no length cap here.
///
/// # Errors
///
/// Reports [`MultiproofError::InvalidProofPayload`] when the statement
/// carries no public-key attribute.
pub fn statement_bits(mp: &crate::Multiproof) -> Result<Vec<bool>, Error> {
    let Some(octets) = mp.attributes.get(&crate::AttrId::PublicKey) else {
        return Err(
            MultiproofError::InvalidProofPayload("the statement carries no public key").into(),
        );
    };
    let mut bits = Vec::with_capacity(octets.len() * 8);
    for &octet in octets {
        for bit in 0..8u32 {
            bits.push(((octet >> bit) & 1) == 1);
        }
    }
    Ok(bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttrId, Attributes, Multiproof};
    use multi_mpcith::Kkw18;

    /// the binding seed the engine tests share
    const BINDING_SEED: [u8; 32] = [0u8; 32];

    /// a fixture circuit the descriptor tests capture and reconstruct
    #[derive(Debug, Clone)]
    struct FixtureCircuit {
        inputs: u32,
        gates: Vec<Gate>,
        outputs: Vec<u32>,
    }

    impl FixtureCircuit {
        fn new(inputs: u32, gates: Vec<Gate>, outputs: Vec<u32>) -> Self {
            Self {
                inputs,
                gates,
                outputs,
            }
        }

        /// the mixed-gate circuit: all five gate variants, three output
        /// wires, three AND gates
        fn mixed() -> Self {
            Self::new(
                5,
                vec![
                    Gate::Xor { a: 0, b: 1 },           // 5
                    Gate::Const(true),                  // 6
                    Gate::XorConst { a: 2, c: true },   // 7
                    Gate::And { a: 5, b: 7 },           // 8
                    Gate::Not { a: 3 },                 // 9
                    Gate::And { a: 8, b: 9 },           // 10
                    Gate::Xor { a: 10, b: 4 },          // 11
                    Gate::XorConst { a: 11, c: false }, // 12
                    Gate::And { a: 11, b: 7 },          // 13
                ],
                vec![8, 12, 13],
            )
        }

        /// the smallest sound shape: one AND gate
        fn one_and() -> Self {
            Self::new(2, vec![Gate::And { a: 0, b: 1 }], vec![2])
        }

        /// an AND-free circuit over the constant, negation, and
        /// constant-XOR variants only
        fn no_and() -> Self {
            Self::new(
                2,
                vec![
                    Gate::Const(true),                 // 2
                    Gate::Not { a: 0 },                // 3
                    Gate::XorConst { a: 1, c: false }, // 4
                ],
                vec![4],
            )
        }

        /// an XOR-only chain, the negative harness of the engine suite
        fn xor_only() -> Self {
            Self::new(
                3,
                vec![Gate::Xor { a: 0, b: 1 }, Gate::XorConst { a: 3, c: true }],
                vec![4],
            )
        }
    }

    impl Circuit for FixtureCircuit {
        fn num_inputs(&self) -> u32 {
            self.inputs
        }

        fn gates(&self) -> &[Gate] {
            &self.gates
        }

        fn output_wires(&self) -> &[u32] {
            &self.outputs
        }

        fn clone_box(&self) -> Box<dyn Circuit> {
            Box::new(self.clone())
        }
    }

    /// the wire value as an index into the wire vector
    fn wire(value: u32) -> usize {
        value as usize
    }

    /// simulate the circuit on the input bits and return the statement
    /// bits over the output wires
    fn evaluate(circuit: &dyn Circuit, inputs: &[bool]) -> Vec<bool> {
        let mut wires: Vec<bool> = inputs.to_vec();
        for gate in circuit.gates() {
            match *gate {
                Gate::Xor { a, b } => wires.push(wires[wire(a)] ^ wires[wire(b)]),
                Gate::And { a, b } => wires.push(wires[wire(a)] & wires[wire(b)]),
                Gate::Not { a } => wires.push(!wires[wire(a)]),
                Gate::Const(value) => wires.push(value),
                Gate::XorConst { a, c } => wires.push(wires[wire(a)] ^ c),
                _ => unreachable!("the fixture circuits define no other gates"),
            }
        }
        circuit
            .output_wires()
            .iter()
            .map(|&value| wires[wire(value)])
            .collect()
    }

    /// the varuint octets of one wire field
    fn varuint(value: u64) -> Vec<u8> {
        Vec::from(Varuint(value))
    }

    /// forge one material form over hand-written gate octets
    fn forge(
        version: u64,
        params: KkwParams,
        inputs: u64,
        gate_count: u64,
        gates: &[&[u8]],
        outputs: &[u64],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&varuint(version));
        bytes.extend_from_slice(&varuint(u64::from(params.parties)));
        bytes.extend_from_slice(&varuint(u64::from(params.instances)));
        bytes.extend_from_slice(&varuint(u64::from(params.checked)));
        bytes.extend_from_slice(&varuint(inputs));
        bytes.extend_from_slice(&varuint(gate_count));
        for gate in gates {
            bytes.extend_from_slice(gate);
        }
        bytes.extend_from_slice(&varuint(outputs.len() as u64));
        for wire in outputs {
            bytes.extend_from_slice(&varuint(*wire));
        }
        bytes
    }

    const PINS: KkwParams = KkwParams::picnic3_l1();

    /// the AND gate over input wires 0 and 1, its two argument octets
    /// beside its tag
    const GATE_AND: [u8; 3] = [0x01, 0x00, 0x01];

    #[test]
    fn test_circuit_steps_round_trip_carries_the_wire() {
        let circuit = FixtureCircuit::mixed();
        let steps = CircuitSteps::new(&circuit, PINS).expect("the mixed circuit captures");
        let decoded = CircuitSteps::decode(steps.to_bytes()).expect("the material decodes");
        assert_eq!(decoded.to_bytes(), steps.to_bytes());
        assert_eq!(decoded.digest(), steps.digest());
        assert_eq!(decoded.params(), PINS);

        let rebuilt = decoded.circuit();
        assert_eq!(rebuilt.num_inputs(), circuit.num_inputs());
        assert_eq!(rebuilt.gates(), circuit.gates());
        assert_eq!(rebuilt.output_wires(), circuit.output_wires());
        // the reconstructed view evaluates like the original circuit
        let witness = [true, false, true, false, true];
        assert_eq!(
            evaluate(rebuilt.as_ref(), &witness),
            evaluate(&circuit, &witness)
        );
        // the reconstructed view clones through its boxed contract
        let cloned = rebuilt.clone_box();
        assert_eq!(cloned.gates(), circuit.gates());
    }

    #[test]
    fn test_check_pins_the_material_digest() {
        let circuit = FixtureCircuit::one_and();
        let steps = CircuitSteps::new(&circuit, PINS).expect("the one-gate circuit captures");
        steps.check().expect("a fresh descriptor pins");
        // rebuild the pair with one flipped material byte under the
        // original digest: the pin rule rejects the mismatch
        let mut tampered_material = steps.to_bytes().to_vec();
        let last = tampered_material.len() - 1;
        tampered_material[last] ^= 0x01;
        let flipped = CircuitSteps {
            material: tampered_material,
            digest: *steps.digest(),
        };
        assert!(matches!(
            flipped.check(),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps digest does not match its material"
            )))
        ));
    }

    #[test]
    fn test_decode_rejects_an_unknown_gate_tag() {
        // two declared gates, the second starting at the unknown tag 5
        let bytes = forge(1, PINS, 4, 2, &[&GATE_AND, &[0x05, 0x00]], &[2]);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps carry an unknown gate tag"
            )))
        ));
    }

    #[test]
    fn test_decode_rejects_truncated_and_trailing_input() {
        // an empty input names no framing at all
        assert!(matches!(
            CircuitSteps::decode(&[]),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps material is empty"
            )))
        ));
        // one octet short of the output wire list truncates inside a varuint
        let steps = CircuitSteps::new(&FixtureCircuit::one_and(), PINS)
            .expect("the one-gate circuit captures");
        let bytes = &steps.to_bytes()[..steps.to_bytes().len() - 1];
        assert!(matches!(
            CircuitSteps::decode(bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps material carries a truncated or malformed varuint"
            )))
        ));
        // an octet after the last output wire is trailing
        let mut bytes = forge(1, PINS, 2, 1, &[&GATE_AND], &[2]);
        bytes.push(0x00);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps material carries trailing bytes"
            )))
        ));
    }

    #[test]
    fn test_decode_rejects_an_output_wire_outside_the_wire_space() {
        // the wire space of two inputs and one gate is wires 0..2, and
        // the output wire 3 sits outside it
        let bytes = forge(1, PINS, 2, 1, &[&GATE_AND], &[3]);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps carry an output wire outside the wire space"
            )))
        ));
    }

    #[test]
    fn test_the_and_free_gate_list_rejects() {
        // the capture mirrors the engine install rule on the AND gate
        assert!(matches!(
            CircuitSteps::new(&FixtureCircuit::no_and(), PINS),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps carry no and gate"
            )))
        ));
        assert!(matches!(
            CircuitSteps::new(&FixtureCircuit::xor_only(), PINS),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps carry no and gate"
            )))
        ));
        // the parse applies the same rule to the wire form
        let bytes = forge(
            1,
            PINS,
            2,
            1,
            &[&[0x02, 0x00]], // one Not gate, no AND
            &[2],
        );
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps carry no and gate"
            )))
        ));
    }

    #[test]
    fn test_decode_rejects_a_gate_count_above_the_engine_gate_cap() {
        // one gate past the cap rejects before any gate octet parses
        let count = CAP_GATES + 1;
        let bytes = forge(1, PINS, 2, count, &[], &[2]);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps material carries a gate count above the engine gate cap"
            )))
        ));
    }

    #[test]
    fn test_decode_rejects_a_non_canonical_framing() {
        // an overlong varuint fails the minimal form at parse
        let mut bytes = forge(1, PINS, 2, 1, &[&GATE_AND], &[2]);
        bytes.splice(0..1, [0x81u8, 0x00]);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps material carries a truncated or malformed varuint"
            )))
        ));
        // a constant argument above 1 names the same gate non-canonically:
        // the canonical re-encoding of the parsed content carries 1, so
        // the digest over the input octets differs and the decode fails
        // closed in the same step; the gate list also carries an AND gate
        // so the digest rule is the check that fires
        let bytes = forge(1, PINS, 2, 2, &[&[0x03, 0x02], &GATE_AND], &[3]);
        assert!(matches!(
            CircuitSteps::decode(&bytes),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the circuit steps digest does not match its material"
            )))
        ));
    }

    #[test]
    fn test_verifier_payload_frames_program_and_steps() {
        let program = crate::program::mpcith_program();
        let steps =
            CircuitSteps::new(&FixtureCircuit::mixed(), PINS).expect("the mixed circuit captures");
        let payload = encode_verifier_payload(&program, &steps);
        let (decoded, decoded_steps) =
            decode_verifier_payload(&payload).expect("the payload parses");
        // the program bytes decode back identically
        assert_eq!(decoded, program);
        assert_eq!(decoded.encode(), program.encode());
        assert_eq!(decoded_steps.to_bytes(), steps.to_bytes());
        assert_eq!(decoded_steps.digest(), steps.digest());
        assert_eq!(decoded_steps.params(), PINS);
        // one octet past the second field rejects
        let mut payload = payload;
        payload.push(0x00);
        assert!(matches!(
            decode_verifier_payload(&payload),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the mpcith verifier payload carries trailing bytes"
            )))
        ));
    }

    #[test]
    fn test_the_engine_binds_the_reconstructed_circuit() {
        let circuit = FixtureCircuit::mixed();
        let steps = CircuitSteps::new(&circuit, PINS).expect("the mixed circuit captures");
        // the reconstructed view installs under the engine contract
        let installed = Kkw18::new(PINS, steps.circuit().as_ref(), BINDING_SEED, BINDING_SEED)
            .expect("the reconstructed circuit installs");
        let decoded = CircuitSteps::decode(steps.to_bytes()).expect("the material decodes");
        let bound = Kkw18::new(PINS, decoded.circuit().as_ref(), BINDING_SEED, BINDING_SEED)
            .expect("the decoded circuit installs");
        // a proof made over the original circuit verifies over the
        // reconstructed one under the same binding seeds
        let prover = Kkw18::new(PINS, &circuit, BINDING_SEED, BINDING_SEED)
            .expect("the original circuit installs");
        let witness = [true, false, true, false, true];
        let statement = evaluate(&circuit, &witness);
        let proof = prover
            .prove(&witness, &statement)
            .expect("the engine proves");
        bound
            .verify(&proof, &statement)
            .expect("the reconstructed engine verifies");
        installed
            .verify(&proof, &statement)
            .expect("the installed engine verifies");
    }

    fn bare_statement() -> Multiproof {
        Multiproof {
            role: crate::Role::Verifier,
            family: crate::Family::Mpcith,
            purpose: crate::Purpose::LogEventAuthorization,
            comment: String::new(),
            attributes: Attributes::new(),
            payload: Vec::new(),
        }
    }

    fn statement_with(octets: &[u8]) -> Multiproof {
        let mut mp = bare_statement();
        mp.attributes.insert(AttrId::PublicKey, octets.to_vec());
        mp
    }

    #[test]
    fn test_statement_bits_unpack_lsb_first() {
        let mp = statement_with(&[0b0000_0101, 0b1000_0000]);
        let bits = statement_bits(&mp).expect("the public key unpacks");
        // the full octet stream unpacks
        assert_eq!(bits.len(), 16);
        // LSB-first within each octet
        assert!(bits[0]);
        assert!(!bits[1]);
        assert!(bits[2]);
        assert!(!bits[7]);
        assert!(!bits[8]);
        assert!(bits[15]);
    }

    #[test]
    fn test_statement_bits_rejects_a_missing_public_key() {
        let mp = bare_statement();
        assert!(matches!(
            statement_bits(&mp),
            Err(Error::Multiproof(MultiproofError::InvalidProofPayload(
                "the statement carries no public key"
            )))
        ));
    }
}
