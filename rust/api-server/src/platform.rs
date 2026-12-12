use std::sync::LazyLock;

use regex::Regex;

use crate::models::{DeviceType, Platform};

fn re(p: &str) -> Regex {
    Regex::new(&format!("(?i){p}")).expect("invalid regex")
}

// ─── CPE vendor/product → platform (checked in order) ─────────────────────────

struct CpePlatformRule {
    patterns: &'static [&'static str],
    platform: Platform,
}

static CPE_PLATFORM_RULES: LazyLock<Vec<(Vec<Regex>, Platform)>> = LazyLock::new(|| {
    let rules: &[CpePlatformRule] = &[
        CpePlatformRule {
            patterns: &["^microsoft/(windows|win32|win64|windows_server|windows_10|windows_11|windows_xp|windows_vista|windows_7|windows_8|windows_rt)"],
            platform: Platform::Windows,
        },
        CpePlatformRule {
            patterns: &["^apple/(macos|mac_os_x|macos_monterey|macos_ventura|macos_sonoma|macos_sequoia)"],
            platform: Platform::MacOS,
        },
        CpePlatformRule {
            patterns: &["^apple/(iphone_os|ipados|ios)"],
            platform: Platform::IOS,
        },
        CpePlatformRule {
            patterns: &["^google/android", "^android"],
            platform: Platform::Android,
        },
        CpePlatformRule {
            patterns: &[
                "^cisco/", "^juniper/", "^fortinet/", "^palo_alto_networks/", "^f5/", "^checkpoint/",
                "^sonicwall/", "^netgear/", "^zyxel/", "^dlink/", "^tp-link/", "^ubiquiti/", "^aruba/",
                "^extreme_networks/", "^barracuda/", "/(router|firewall|switch|vpn|ids|ips|utm)",
            ],
            platform: Platform::Network,
        },
        CpePlatformRule {
            patterns: &[
                "^amazon/(aws|ec2|s3|lambda|rds|eks|ecs)",
                "^microsoft/(azure|office_365|sharepoint_online|teams)",
                "^google/(cloud|kubernetes_engine|gke|gcp)",
                "^hashicorp/", "^terraform/",
            ],
            platform: Platform::Cloud,
        },
        CpePlatformRule {
            patterns: &[
                "^google/chrome", "^mozilla/firefox", "^apple/safari", "^microsoft/edge",
                "^opera/", "^brave/",
            ],
            platform: Platform::Browser,
        },
        CpePlatformRule {
            patterns: &[
                "^linux/(linux_kernel|kernel)", "^redhat/", "^canonical/", "^debian/", "^ubuntu/",
                "^suse/", "^fedora/", "^centos/", "^almalinux/", "^rockylinux/", "^arch_linux/",
                "^gentoo/", "^alpine_linux/",
            ],
            platform: Platform::Linux,
        },
        CpePlatformRule {
            patterns: &[
                "^apache/", "^nginx/", "^microsoft/iis", "^microsoft/(sql_server|exchange_server|sharepoint_server)",
                "^oracle/(database|mysql|weblogic)", "^ibm/(websphere|db2)", "^vmware/", "^citrix/",
                "^openssl/", "/(server|daemon|service|backend)",
            ],
            platform: Platform::Server,
        },
        CpePlatformRule {
            patterns: &[
                "^siemens/", "^schneider_electric/", "^honeywell/", "^ge/", "^rockwell_automation/",
                "/(firmware|bios|uefi|bootloader|embedded)",
            ],
            platform: Platform::Firmware,
        },
    ];
    rules
        .iter()
        .map(|r| (r.patterns.iter().map(|p| re(p)).collect(), r.platform))
        .collect()
});

// Description keyword hints (fallback when CPE data is absent)
static DESC_PLATFORM_HINTS: LazyLock<Vec<(Regex, Platform)>> = LazyLock::new(|| {
    let hints: &[(&str, Platform)] = &[
        (r"\bwindows\b", Platform::Windows),
        (r"\bmacos\b|\bmac os\b|\bos x\b", Platform::MacOS),
        (r"\blinux\b|\bkernel\b", Platform::Linux),
        (r"\bios\b|\biphone\b|\bipad\b", Platform::IOS),
        (r"\bandroid\b", Platform::Android),
        (
            r"\brouter\b|\bfirewall\b|\bswitch\b|\bvpn\b|\bnetwork device\b",
            Platform::Network,
        ),
        (r"\baws\b|\bazure\b|\bgcp\b|\bcloud\b", Platform::Cloud),
        (
            r"\bchrome\b|\bfirefox\b|\bsafari\b|\bbrowser\b",
            Platform::Browser,
        ),
        (
            r"\bfirmware\b|\bbios\b|\buefi\b|\bembedded\b",
            Platform::Firmware,
        ),
        (r"\bserver\b|\bdatabase\b|\bweb server\b", Platform::Server),
    ];
    hints.iter().map(|(p, pl)| (re(p), *pl)).collect()
});

pub fn detect_platforms(cpe_strings: &[String], description: &str) -> Vec<Platform> {
    let mut found: Vec<Platform> = Vec::new();

    for cpe in cpe_strings {
        let parts: Vec<&str> = cpe.split(':').collect();
        if parts.len() < 5 {
            continue;
        }
        let vendor_product = format!("{}/{}", parts[3], parts[4]);
        for (patterns, platform) in CPE_PLATFORM_RULES.iter() {
            if patterns.iter().any(|p| p.is_match(&vendor_product)) {
                if !found.contains(platform) {
                    found.push(*platform);
                }
                break;
            }
        }
    }

    if found.is_empty() {
        for (hint, platform) in DESC_PLATFORM_HINTS.iter() {
            if hint.is_match(description) && !found.contains(platform) {
                found.push(*platform);
            }
        }
    }

    if found.is_empty() {
        vec![Platform::Other]
    } else {
        found
    }
}

// ─── CPE → device type ───────────────────────────────────────────────────────

struct CpeDeviceRule {
    patterns: &'static [&'static str],
    device_type: DeviceType,
}

static CPE_DEVICE_TYPE_RULES: LazyLock<Vec<(Vec<Regex>, DeviceType)>> = LazyLock::new(|| {
    let rules: &[CpeDeviceRule] = &[
        CpeDeviceRule {
            patterns: &["^vmware/(workstation|fusion|player)", "^oracle/virtualbox", "^innotek/virtualbox", "^parallels/parallels_desktop"],
            device_type: DeviceType::EndpointVm,
        },
        CpeDeviceRule {
            patterns: &["^apple/(iphone_os|ipados|ios)", "^google/android"],
            device_type: DeviceType::Mobile,
        },
        CpeDeviceRule {
            patterns: &[
                "^microsoft/(windows_10|windows_11|windows_8|windows_7|windows_vista|windows_xp|windows_rt)",
                "^apple/(macos|mac_os_x|macos_monterey|macos_ventura|macos_sonoma|macos_sequoia)",
                "^microsoft/(office|excel|word|powerpoint|outlook|onenote|access|publisher|visio|project)",
                "^adobe/(acrobat|reader|flash_player|shockwave_player|photoshop|illustrator)",
                "^google/(chrome|chrome_os)", "^mozilla/firefox", "^microsoft/edge", "^apple/safari", "^opera/",
            ],
            device_type: DeviceType::Endpoint,
        },
        CpeDeviceRule {
            patterns: &[
                "^cisco/", "^juniper/", "^fortinet/", "^palo_alto_networks/", "^f5/", "^checkpoint/",
                "^sonicwall/", "^netgear/", "^zyxel/", "^dlink/", "^tp-link/", "^ubiquiti/", "^aruba/",
            ],
            device_type: DeviceType::Network,
        },
        CpeDeviceRule {
            patterns: &[
                "^amazon/(aws|ec2|s3|lambda|rds|eks)",
                "^microsoft/(azure|office_365|sharepoint_online|teams)",
                "^google/(cloud|kubernetes_engine|gke)",
            ],
            device_type: DeviceType::Cloud,
        },
        CpeDeviceRule {
            patterns: &[
                "^microsoft/windows_server", "^linux/(linux_kernel|kernel)", "^redhat/", "^canonical/",
                "^debian/", "^ubuntu/", "^suse/", "^fedora/", "^centos/", "^apache/", "^nginx/",
                "^microsoft/(iis|sql_server|exchange_server|sharepoint_server|hyper-v)",
                "^oracle/(database|mysql|weblogic)", "^ibm/(websphere|db2)",
                "^vmware/(esxi|vsphere|vcenter)", "^citrix/", "^openssl/",
            ],
            device_type: DeviceType::Server,
        },
    ];
    rules
        .iter()
        .map(|r| (r.patterns.iter().map(|p| re(p)).collect(), r.device_type))
        .collect()
});

static DESC_DEVICE_TYPE_HINTS: LazyLock<Vec<(Regex, DeviceType)>> = LazyLock::new(|| {
    let hints: &[(&str, DeviceType)] = &[
        (
            r"vmware workstation|virtualbox|parallels desktop|vmware fusion",
            DeviceType::EndpointVm,
        ),
        (
            r"\biphone\b|\bipad\b|\bipados\b|\bandroid\b",
            DeviceType::Mobile,
        ),
        (
            r"windows (10|11|8\.1|8|7|vista|xp)\b|laptop|desktop|workstation|\bmacos\b|\bmac os\b",
            DeviceType::Endpoint,
        ),
        (
            r"windows server|linux kernel|\bubuntu\b|\bdebian\b|\bcentos\b|\bred hat\b|exchange server|sql server|\bnginx\b|\bapache\b",
            DeviceType::Server,
        ),
        (
            r"\brouter\b|\bfirewall\b|\bswitch\b|\bnetwork device\b",
            DeviceType::Network,
        ),
        (r"\baws\b|\bazure\b|\bgcp\b|\bcloud\b", DeviceType::Cloud),
    ];
    hints.iter().map(|(p, d)| (re(p), *d)).collect()
});

pub fn detect_device_type(cpe_strings: &[String], description: &str) -> DeviceType {
    for cpe in cpe_strings {
        let parts: Vec<&str> = cpe.split(':').collect();
        if parts.len() < 5 {
            continue;
        }
        let vendor_product = format!("{}/{}", parts[3], parts[4]);
        for (patterns, device_type) in CPE_DEVICE_TYPE_RULES.iter() {
            if patterns.iter().any(|p| p.is_match(&vendor_product)) {
                return *device_type;
            }
        }
    }
    for (hint, device_type) in DESC_DEVICE_TYPE_HINTS.iter() {
        if hint.is_match(description) {
            return *device_type;
        }
    }
    DeviceType::Other
}

// ─── KEV vendor/project text → platform / device type (no CPE strings) ────────

static VENDOR_PLATFORM_MAP: LazyLock<Vec<(Regex, Platform)>> = LazyLock::new(|| {
    let map: &[(&str, Platform)] = &[
        (r"\bmicrosoft\b", Platform::Windows),
        (r"\bapple\b", Platform::MacOS),
        (r"\bgoogle\b", Platform::Android),
        (
            r"\blinux\b|\bredhat\b|\bcanonical\b|\bdebian\b|\bubuntu\b|\bsuse\b|\bfedora\b",
            Platform::Linux,
        ),
        (
            r"\bcisco\b|\bjuniper\b|\bfortinet\b|\bpalo alto\b|\bf5\b|\bsonicwall\b|\bnetgear\b|\bzyxel\b|\bd-?link\b|\btp-?link\b|\bubiquiti\b|\baruba\b",
            Platform::Network,
        ),
        (
            r"\bvmware\b|\bcitrix\b|\boracle\b|\bapache\b|\bnginx\b|\bibm\b|\bsap\b",
            Platform::Server,
        ),
        (
            r"\bamazon\b|\baws\b|\bazure\b|\bgcp\b|\bhashicorp\b",
            Platform::Cloud,
        ),
        (
            r"\bsiemens\b|\bschneider\b|\bhoneywell\b|\bge \b|\brockwell\b",
            Platform::Firmware,
        ),
        (r"\badobe\b|\bmozilla\b", Platform::Other),
    ];
    map.iter().map(|(p, pl)| (re(p), *pl)).collect()
});

static VENDOR_DEVICE_TYPE_MAP: LazyLock<Vec<(Regex, DeviceType)>> = LazyLock::new(|| {
    let map: &[(&str, DeviceType)] = &[
        (
            r"vmware workstation|vmware fusion|virtualbox|parallels desktop",
            DeviceType::EndpointVm,
        ),
        (
            r"\biphone\b|\bipad\b|\bios\b|\bandroid\b",
            DeviceType::Mobile,
        ),
        (r"\bapple\b", DeviceType::Endpoint),
        (r"\bgoogle\b.*\bchrome\b|\bchromium\b", DeviceType::Endpoint),
        (r"\bgoogle\b.*\bandroid\b", DeviceType::Mobile),
        (r"\bgoogle\b", DeviceType::Mobile),
        (
            r"\bcisco\b|\bjuniper\b|\bfortinet\b|\bpalo alto\b|\bf5\b|\bsonicwall\b|\bnetgear\b|\bzyxel\b|\bd-?link\b|\btp-?link\b|\bubiquiti\b|\baruba\b",
            DeviceType::Network,
        ),
        (r"\bamazon\b|\baws\b|\bazure\b|\bgcp\b", DeviceType::Cloud),
        (r"\bvmware\b", DeviceType::Server),
        (
            r"\blinux\b|\bredhat\b|\bcanonical\b|\bdebian\b|\bubuntu\b|\bsuse\b|\bfedora\b",
            DeviceType::Server,
        ),
    ];
    map.iter().map(|(p, d)| (re(p), *d)).collect()
});

pub fn detect_platform_from_vendor(vendor_project: &str, description: &str) -> Vec<Platform> {
    for (pattern, platform) in VENDOR_PLATFORM_MAP.iter() {
        if pattern.is_match(vendor_project) {
            return vec![*platform];
        }
    }
    for (hint, platform) in DESC_PLATFORM_HINTS.iter() {
        if hint.is_match(description) {
            return vec![*platform];
        }
    }
    vec![Platform::Other]
}

pub fn detect_device_type_from_vendor(
    vendor_project: &str,
    product: &str,
    description: &str,
) -> DeviceType {
    let combined = format!("{vendor_project} {product}");
    for (pattern, device_type) in VENDOR_DEVICE_TYPE_MAP.iter() {
        if pattern.is_match(&combined) {
            return *device_type;
        }
    }
    if re(r"\bmicrosoft\b").is_match(vendor_project) {
        if re(r"windows server").is_match(&combined) {
            return DeviceType::Server;
        }
        if re(r"windows (10|11|8|7|vista|xp|rt)\b|windows client").is_match(&combined) {
            return DeviceType::Endpoint;
        }
        if re(r"exchange|sql server|sharepoint server|hyper-v|iis|biztalk|system center")
            .is_match(&combined)
        {
            return DeviceType::Server;
        }
        if re(r"azure|office 365|teams.*online|sharepoint online").is_match(&combined) {
            return DeviceType::Cloud;
        }
        return DeviceType::Endpoint;
    }
    for (hint, device_type) in DESC_DEVICE_TYPE_HINTS.iter() {
        if hint.is_match(description) {
            return *device_type;
        }
    }
    DeviceType::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms_windows_from_cpe() {
        let cpes = vec!["cpe:2.3:o:microsoft:windows_10:1607:*:*:*:*:*:*:*".to_string()];
        assert_eq!(detect_platforms(&cpes, ""), vec![Platform::Windows]);
    }

    #[test]
    fn platforms_linux_distro_cpe() {
        let cpes = vec!["cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*".to_string()];
        assert_eq!(detect_platforms(&cpes, ""), vec![Platform::Linux]);
    }

    #[test]
    fn platforms_description_fallback() {
        assert_eq!(
            detect_platforms(&[], "A vulnerability in the Linux kernel scheduler"),
            vec![Platform::Linux]
        );
    }

    #[test]
    fn platforms_other() {
        assert_eq!(
            detect_platforms(&[], "some unrelated text with no platform hints"),
            vec![Platform::Other]
        );
    }

    #[test]
    fn platforms_malformed_cpe_skipped() {
        let cpes = vec!["not-a-cpe-string".to_string()];
        assert_eq!(
            detect_platforms(&cpes, "windows update issue"),
            vec![Platform::Windows]
        );
    }

    #[test]
    fn platforms_multiple() {
        let cpes = vec![
            "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*".to_string(),
            "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*".to_string(),
        ];
        let result = detect_platforms(&cpes, "");
        assert!(result.contains(&Platform::Windows));
        assert!(result.contains(&Platform::Browser));
    }

    #[test]
    fn device_vm_is_endpoint_vm() {
        let cpes = vec!["cpe:2.3:a:vmware:workstation:17.0:*:*:*:*:*:*:*".to_string()];
        assert_eq!(detect_device_type(&cpes, ""), DeviceType::EndpointVm);
    }

    #[test]
    fn device_windows_server_is_server() {
        let cpes = vec!["cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*".to_string()];
        assert_eq!(detect_device_type(&cpes, ""), DeviceType::Server);
    }

    #[test]
    fn device_mobile() {
        let cpes = vec!["cpe:2.3:o:google:android:13.0:*:*:*:*:*:*:*".to_string()];
        assert_eq!(detect_device_type(&cpes, ""), DeviceType::Mobile);
    }

    #[test]
    fn device_other() {
        assert_eq!(
            detect_device_type(&[], "no useful signal here"),
            DeviceType::Other
        );
    }
}
