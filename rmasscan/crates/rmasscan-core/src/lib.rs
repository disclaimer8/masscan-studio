#![forbid(unsafe_code)]
//! Порт ядра masscan (AGPL-3.0). Источник: masscan © Robert David Graham,
//! github.com/robertdavidgraham/masscan, HEAD 8e6b3b0.

pub mod arp;
pub mod banner;
pub mod blackrock;
pub mod blackrock2;
mod bytes;
pub mod checksum;
pub mod config;
pub mod cookie;
pub mod massip;
pub mod ndp;
pub mod packet;
pub mod payloads;
pub mod probe;
pub mod ranges;
pub mod ranges6;
pub mod receive;
pub mod scan;
pub mod stack;
pub mod targets;
pub mod tcp_frame;
pub mod throttle;
pub mod top_ports;
#[cfg(test)]
mod udp_c_vectors;

/// Версия masscan, с которой сверяется порт.
pub const ORACLE_MASSCAN_VERSION: &str = "1.3.9-integration";

#[cfg(test)]
mod tests {
    #[test]
    fn version_constant_matches_oracle() {
        assert_eq!(super::ORACLE_MASSCAN_VERSION, "1.3.9-integration");
    }
}
