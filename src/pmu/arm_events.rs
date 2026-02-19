//! ARM PMU event codes for aarch64
//!
//! These are architecture-defined events from the ARM Architecture Reference
//! Manual (ARM DDI 0487). Availability depends on the specific core:
//!
//! - Cortex-A76/A77/A78/X1/X2/X3: ASE_SPEC, VFP_SPEC
//! - Neoverse N1/N2/V1/V2: ASE_SPEC, VFP_SPEC, SVE_INST_SPEC
//! - Older cores (A53/A55/A72): May not support these events
//!
//! We always try_open — failure is graceful (returns None).

/// Advanced SIMD (NEON) operations speculatively executed.
/// Counts 128-bit NEON instructions. Available on Cortex-A76+, Neoverse N1+.
pub const ASE_SPEC: u64 = 0x0074;

/// Scalar VFP operations speculatively executed.
/// Counts scalar floating-point instructions. Available on Cortex-A76+.
pub const VFP_SPEC: u64 = 0x0075;

/// SVE instructions speculatively executed.
/// Only available on SVE-capable cores (Neoverse V1/V2, Cortex-X2+).
/// Will fail to open on cores without SVE — that's expected.
pub const SVE_INST_SPEC: u64 = 0x8006;
