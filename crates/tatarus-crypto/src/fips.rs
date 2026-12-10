//! Startup checks for the separately linked Linux FIPS build.

#[cfg(not(target_os = "linux"))]
compile_error!("the TatarusGate FIPS build targets Linux");

/// Exact AWS-LC version identified in the static module security policy.
pub const MODULE_VERSION: &str = "4.0.0";

/// Safe startup error for a failed cryptographic module check.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// The linked module failed to enter FIPS mode.
    #[error("AWS-LC FIPS mode unavailable")]
    Mode,
    /// The linked module did not report the pinned release version.
    #[error("unexpected AWS-LC FIPS module version")]
    Version,
    /// The module's cryptographic self-test failed.
    #[error("AWS-LC FIPS self-test failed")]
    SelfTest,
}

/// Checks the linked module before the caller performs any operations.
///
/// # Errors
/// Refuses an inactive FIPS mode, a different module, or a failed self-test.
pub fn verify_startup() -> Result<(), StartupError> {
    aws_lc_rs::try_fips_mode().map_err(|_| StartupError::Mode)?;
    if aws_lc_rs::fips_version() != Some(4) || aws_lc_rs::awslc_version() != MODULE_VERSION {
        return Err(StartupError::Version);
    }
    aws_lc_rs::try_fips_self_test().map_err(|_| StartupError::SelfTest)
}

#[cfg(test)]
mod tests {
    #[test]
    fn startup_checks_the_linked_module_and_rejects_a_non_fips_build() {
        if aws_lc_rs::fips_version().is_some() {
            assert!(super::verify_startup().is_ok());
        } else {
            assert!(matches!(
                super::verify_startup(),
                Err(super::StartupError::Mode)
            ));
        }
    }
}
