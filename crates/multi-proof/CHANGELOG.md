# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Earlier releases are recorded in the workspace root changelog.

## [0.10.2] - 2026-12-30

The audit-fix patch release. The wire value cap now derives from the
in-memory cap, and the crate root forbids unsafe code on the default
build.

### Fixed

- **MP-17.** `MAX_PUBLIC_VALUES_WIRE` derives from `MAX_PUBLIC_VALUES`
  through `usize_as_u64`, so the wire gate and the maximum the error
  names cannot drift apart; the cap test pins both constants together
  at compile time and asserts the exact 257/256 rejection. The value
  stays 256 and the wire form is unchanged.

### Security

- **XC-15.** `#![cfg_attr(not(feature = "vbare"), forbid(unsafe_code))]`
  at the crate root; the generated sealed-wire modules keep their
  scoped allowance under the manifest deny for the vbare build.
