use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplinkMode {
    Single,
    Failover,
    LoadBalance,
    PolicyRouting,
    BondedTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkUplinkCapabilities {
    pub minimum_active_uplinks: usize,
    pub maximum_active_uplinks: Option<usize>,
    pub supported_modes: &'static [UplinkMode],
}

impl NetworkUplinkCapabilities {
    pub fn validate(
        &self,
        active_uplinks: usize,
        mode: UplinkMode,
        remote_endpoint_configured: bool,
    ) -> Result<(), UplinkCapabilityError> {
        if active_uplinks < self.minimum_active_uplinks {
            return Err(UplinkCapabilityError::TooFewUplinks {
                minimum: self.minimum_active_uplinks,
                actual: active_uplinks,
            });
        }
        if let Some(maximum) = self.maximum_active_uplinks
            && active_uplinks > maximum
        {
            return Err(UplinkCapabilityError::TooManyUplinks {
                maximum,
                actual: active_uplinks,
            });
        }
        if !self.supported_modes.contains(&mode) {
            return Err(UplinkCapabilityError::UnsupportedMode(mode));
        }
        if mode == UplinkMode::Single && active_uplinks != 1 {
            return Err(UplinkCapabilityError::SingleModeRequiresOneUplink(
                active_uplinks,
            ));
        }
        if mode != UplinkMode::Single && active_uplinks < 2 {
            return Err(UplinkCapabilityError::MultiUplinkModeRequiresTwoUplinks(
                active_uplinks,
            ));
        }
        if mode == UplinkMode::BondedTunnel && !remote_endpoint_configured {
            return Err(UplinkCapabilityError::BondedTunnelRequiresRemoteEndpoint);
        }
        Ok(())
    }
}

pub const PRODUCT_UPLINK_CAPABILITIES: NetworkUplinkCapabilities = NetworkUplinkCapabilities {
    minimum_active_uplinks: 1,
    maximum_active_uplinks: None,
    supported_modes: &[
        UplinkMode::Single,
        UplinkMode::Failover,
        UplinkMode::LoadBalance,
        UplinkMode::PolicyRouting,
        UplinkMode::BondedTunnel,
    ],
};

pub const SINGLE_UPLINK_EXECUTION_CAPABILITIES: NetworkUplinkCapabilities =
    NetworkUplinkCapabilities {
        minimum_active_uplinks: 1,
        maximum_active_uplinks: Some(1),
        supported_modes: &[UplinkMode::Single],
    };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplinkCapabilityError {
    TooFewUplinks { minimum: usize, actual: usize },
    TooManyUplinks { maximum: usize, actual: usize },
    UnsupportedMode(UplinkMode),
    SingleModeRequiresOneUplink(usize),
    MultiUplinkModeRequiresTwoUplinks(usize),
    BondedTunnelRequiresRemoteEndpoint,
}

impl fmt::Display for UplinkCapabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooFewUplinks { minimum, actual } => write!(
                formatter,
                "at least {minimum} active uplink is required, got {actual}"
            ),
            Self::TooManyUplinks { maximum, actual } => write!(
                formatter,
                "the current executor supports at most {maximum} active uplink, got {actual}"
            ),
            Self::UnsupportedMode(mode) => {
                write!(
                    formatter,
                    "uplink mode {mode:?} is not supported by this executor"
                )
            }
            Self::SingleModeRequiresOneUplink(actual) => {
                write!(
                    formatter,
                    "single-uplink mode requires one uplink, got {actual}"
                )
            }
            Self::MultiUplinkModeRequiresTwoUplinks(actual) => write!(
                formatter,
                "multi-uplink mode requires at least two uplinks, got {actual}"
            ),
            Self::BondedTunnelRequiresRemoteEndpoint => {
                formatter.write_str("bonded-tunnel mode requires a configured remote endpoint")
            }
        }
    }
}

impl std::error::Error for UplinkCapabilityError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_model_has_no_artificial_uplink_limit() {
        assert_eq!(PRODUCT_UPLINK_CAPABILITIES.maximum_active_uplinks, None);
        assert!(
            PRODUCT_UPLINK_CAPABILITIES
                .validate(32, UplinkMode::LoadBalance, false)
                .is_ok()
        );
    }

    #[test]
    fn single_uplink_path_remains_fail_closed_above_one_uplink() {
        assert_eq!(
            SINGLE_UPLINK_EXECUTION_CAPABILITIES.validate(2, UplinkMode::Single, false),
            Err(UplinkCapabilityError::TooManyUplinks {
                maximum: 1,
                actual: 2,
            })
        );
        assert_eq!(
            SINGLE_UPLINK_EXECUTION_CAPABILITIES.validate(2, UplinkMode::Failover, false),
            Err(UplinkCapabilityError::TooManyUplinks {
                maximum: 1,
                actual: 2,
            })
        );
    }

    #[test]
    fn true_aggregation_requires_a_remote_endpoint() {
        assert_eq!(
            PRODUCT_UPLINK_CAPABILITIES.validate(2, UplinkMode::BondedTunnel, false),
            Err(UplinkCapabilityError::BondedTunnelRequiresRemoteEndpoint)
        );
        assert!(
            PRODUCT_UPLINK_CAPABILITIES
                .validate(2, UplinkMode::BondedTunnel, true)
                .is_ok()
        );
    }

    #[test]
    fn multi_uplink_modes_require_at_least_two_lines() {
        assert_eq!(
            PRODUCT_UPLINK_CAPABILITIES.validate(1, UplinkMode::Failover, false),
            Err(UplinkCapabilityError::MultiUplinkModeRequiresTwoUplinks(1))
        );
    }
}
