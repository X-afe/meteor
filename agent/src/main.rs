// SPDX-License-Identifier: MPL-2.0

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn startup_banner() -> String {
    format!("meteor-bot v{AGENT_VERSION} (gRPC + mTLS attack agent)")
}

fn main() {
    println!("{}", startup_banner());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_includes_version() {
        let banner = startup_banner();
        assert!(banner.contains("meteor-bot"));
        assert!(banner.contains(AGENT_VERSION));
    }
}
