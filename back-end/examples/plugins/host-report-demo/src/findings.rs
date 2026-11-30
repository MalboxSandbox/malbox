//! The semantic layer: what the platform indexes across runs. These feed the
//! Indicators tab and the Overview's ATT&CK and contacted-hosts lists.

use malbox::prelude::*;

pub(crate) const SUMMARY: &str = "UPX-packed dropper that unpacks a ransomware DLL, dumps LSASS \
     memory, starts itself at sign-in through a Run key and beacons over HTTPS every 60 seconds \
     to a domain registered three days before the run.";

/// SHA-256 of the dropped `svchost.exe`, as the design shows it.
pub(crate) const DROPPED_EXE_SHA256: &str =
    "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

pub(crate) const C2_DOMAIN: &str = "cdn-telemetry-sync.example";
pub(crate) const C2_IP: &str = "203.0.113.42";
pub(crate) const PAYLOAD_HOST: &str = "198.51.100.7";
pub(crate) const PAYLOAD_URL: &str = "http://198.51.100.7/st2.bin";
pub(crate) const RUN_KEY: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
pub(crate) const MUTEX: &str = "Global\\MsUpd_7f3a";

pub(crate) fn indicators() -> Vec<Indicator> {
    vec![
        // Network.
        Indicator::new(IndicatorKind::NetworkDomain, C2_DOMAIN)
            .context("DNS query, registered 3 days ago")
            .first_seen("2026-11-29T14:02:04Z"),
        Indicator::new(IndicatorKind::NetworkIpv4, C2_IP)
            .context("HTTPS beacon every 60s")
            .first_seen("2026-11-29T14:02:04Z"),
        Indicator::new(
            IndicatorKind::NetworkUrl,
            "https://cdn-telemetry-sync.example/api/v2/ping",
        )
        .context("C2 endpoint"),
        Indicator::new(IndicatorKind::NetworkUrl, PAYLOAD_URL).context("Second stage download"),
        Indicator::new(IndicatorKind::NetworkIpv4, PAYLOAD_HOST).context("Payload host"),
        // Host.
        Indicator::new(
            IndicatorKind::HostRegistryKey,
            format!("{RUN_KEY}\\Updater"),
        )
        .context("Starts the dropper at sign-in"),
        Indicator::new(IndicatorKind::HostFilePath, "%APPDATA%\\svchost.exe")
            .context("Dropped, then started"),
        Indicator::new(IndicatorKind::HostMutex, MUTEX).context("Single-instance lock"),
        // Hashes.
        Indicator::new(IndicatorKind::HashSha256, DROPPED_EXE_SHA256)
            .context("Dropped svchost.exe"),
    ]
}

pub(crate) fn ttps() -> Vec<Ttp> {
    vec![
        Ttp::new("T1486", "Data Encrypted for Impact")
            .evidence("YARA match on the encryption routine"),
        Ttp::new("T1003.001", "OS Credential Dumping: LSASS Memory")
            .evidence("lsass.exe memory read and dumped"),
        Ttp::new("T1055", "Process Injection")
            .evidence("svchost.exe writes code into explorer.exe"),
        Ttp::new("T1547.001", "Registry Run Keys / Startup Folder")
            .evidence("Run key \"Updater\" created"),
        Ttp::new("T1071.001", "Application Layer Protocol: Web Protocols")
            .evidence("HTTPS beacon every 60s"),
        Ttp::new("T1105", "Ingress Tool Transfer").evidence("st2.bin downloaded over HTTP"),
        Ttp::new("T1059.001", "Command and Scripting Interpreter: PowerShell")
            .evidence("Hidden PowerShell runs update.ps1"),
        Ttp::new("T1027.002", "Obfuscated Files: Software Packing")
            .evidence("UPX-packed executable"),
        Ttp::new("T1082", "System Information Discovery")
            .evidence("Queries computer name, locale and MachineGuid"),
    ]
}
