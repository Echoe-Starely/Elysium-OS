use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HomeNetworkSettings {
    pub router_address: Ipv4Addr,
    pub prefix_length: u8,
    pub address_assignment: AddressAssignment,
    pub dns: HomeDnsSettings,
    pub ipv6: HomeIpv6Mode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum AddressAssignment {
    Automatic {
        start: Ipv4Addr,
        end: Ipv4Addr,
        lease_hours: u16,
    },
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum HomeDnsSettings {
    Router,
    Custom { servers: Vec<IpAddr> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HomeIpv6Mode {
    Automatic,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HomeNetworkSnapshot {
    pub schema_version: u8,
    pub source: HomeNetworkSource,
    pub settings: HomeNetworkSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HomeNetworkSource {
    Openwrt,
    Simulation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeNetworkValidationError {
    RouterAddressMustBePrivate,
    InvalidPrefixLength,
    RouterAddressIsReserved,
    AddressRangeOutsideNetwork,
    AddressRangeIncludesRouter,
    AddressRangeOrder,
    InvalidLeaseHours,
    InvalidDnsServers,
}

impl fmt::Display for HomeNetworkValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::RouterAddressMustBePrivate => "the home router address must be private IPv4",
            Self::InvalidPrefixLength => "the home IPv4 prefix length must be within 16..=30",
            Self::RouterAddressIsReserved => {
                "the router address cannot be the network or broadcast address"
            }
            Self::AddressRangeOutsideNetwork => {
                "the automatic address range must stay inside the home network"
            }
            Self::AddressRangeIncludesRouter => {
                "the automatic address range cannot include the router address"
            }
            Self::AddressRangeOrder => "the automatic address range start must not exceed its end",
            Self::InvalidLeaseHours => "the address lease must be within 1..=168 hours",
            Self::InvalidDnsServers => "custom DNS requires one to four unicast addresses",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for HomeNetworkValidationError {}

impl HomeNetworkSettings {
    pub fn validate(&self) -> Result<(), HomeNetworkValidationError> {
        if !self.router_address.is_private() {
            return Err(HomeNetworkValidationError::RouterAddressMustBePrivate);
        }
        if !(16..=30).contains(&self.prefix_length) {
            return Err(HomeNetworkValidationError::InvalidPrefixLength);
        }
        let mask = prefix_mask(self.prefix_length);
        let router = u32::from(self.router_address);
        let network = router & mask;
        let broadcast = network | !mask;
        if router == network || router == broadcast {
            return Err(HomeNetworkValidationError::RouterAddressIsReserved);
        }
        if let AddressAssignment::Automatic {
            start,
            end,
            lease_hours,
        } = self.address_assignment
        {
            let start = u32::from(start);
            let end = u32::from(end);
            if start > end {
                return Err(HomeNetworkValidationError::AddressRangeOrder);
            }
            if start <= network
                || end >= broadcast
                || start & mask != network
                || end & mask != network
            {
                return Err(HomeNetworkValidationError::AddressRangeOutsideNetwork);
            }
            if (start..=end).contains(&router) {
                return Err(HomeNetworkValidationError::AddressRangeIncludesRouter);
            }
            if !(1..=168).contains(&lease_hours) {
                return Err(HomeNetworkValidationError::InvalidLeaseHours);
            }
        }
        if let HomeDnsSettings::Custom { servers } = &self.dns
            && (servers.is_empty()
                || servers.len() > 4
                || servers.iter().any(is_invalid_dns_server))
        {
            return Err(HomeNetworkValidationError::InvalidDnsServers);
        }
        Ok(())
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(prefix_mask(self.prefix_length))
    }

    pub fn dhcp_start_offset(&self) -> Option<u32> {
        match self.address_assignment {
            AddressAssignment::Automatic { start, .. } => {
                let network = u32::from(self.router_address) & prefix_mask(self.prefix_length);
                Some(u32::from(start) - network)
            }
            AddressAssignment::Manual => None,
        }
    }

    pub fn dhcp_limit(&self) -> Option<u32> {
        match self.address_assignment {
            AddressAssignment::Automatic { start, end, .. } => {
                Some(u32::from(end) - u32::from(start) + 1)
            }
            AddressAssignment::Manual => None,
        }
    }
}

fn prefix_mask(prefix_length: u8) -> u32 {
    u32::MAX
        .checked_shl((32 - prefix_length) as u32)
        .unwrap_or(0)
}

fn is_invalid_dns_server(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_unspecified() || address.is_broadcast() || address.is_multicast()
        }
        IpAddr::V6(address) => address.is_unspecified() || address.is_multicast(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn settings() -> HomeNetworkSettings {
        HomeNetworkSettings {
            router_address: Ipv4Addr::new(192, 168, 50, 1),
            prefix_length: 24,
            address_assignment: AddressAssignment::Automatic {
                start: Ipv4Addr::new(192, 168, 50, 50),
                end: Ipv4Addr::new(192, 168, 50, 199),
                lease_hours: 12,
            },
            dns: HomeDnsSettings::Custom {
                servers: vec![
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
                ],
            },
            ipv6: HomeIpv6Mode::Automatic,
        }
    }

    #[test]
    fn validates_a_dual_stack_home_profile() {
        let value = settings();
        value.validate().unwrap();
        assert_eq!(value.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(value.dhcp_start_offset(), Some(50));
        assert_eq!(value.dhcp_limit(), Some(150));
    }

    #[test]
    fn rejects_public_or_unsafe_address_ranges() {
        let mut value = settings();
        value.router_address = Ipv4Addr::new(8, 8, 8, 8);
        assert_eq!(
            value.validate(),
            Err(HomeNetworkValidationError::RouterAddressMustBePrivate)
        );

        let mut value = settings();
        value.address_assignment = AddressAssignment::Automatic {
            start: Ipv4Addr::new(192, 168, 49, 2),
            end: Ipv4Addr::new(192, 168, 50, 200),
            lease_hours: 12,
        };
        assert_eq!(
            value.validate(),
            Err(HomeNetworkValidationError::AddressRangeOutsideNetwork)
        );
    }

    #[test]
    fn rejects_a_range_containing_the_router_and_invalid_dns() {
        let mut value = settings();
        value.address_assignment = AddressAssignment::Automatic {
            start: Ipv4Addr::new(192, 168, 50, 1),
            end: Ipv4Addr::new(192, 168, 50, 10),
            lease_hours: 12,
        };
        assert_eq!(
            value.validate(),
            Err(HomeNetworkValidationError::AddressRangeIncludesRouter)
        );

        let mut value = settings();
        value.dns = HomeDnsSettings::Custom { servers: vec![] };
        assert_eq!(
            value.validate(),
            Err(HomeNetworkValidationError::InvalidDnsServers)
        );
    }
}
