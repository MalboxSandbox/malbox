//! Sigma log sources of Rustinel events.
//!
//! The table follows Rustinel v1.13.0 `Engine::concrete_logsource_aliases`
//! (`src/engine/logsource.rs`) and the file and registry rows of
//! `src/models/event_actions.rs`; the product of every route is the event's
//! platform.

use crate::event::{Kind, Route};

/// Sysmon-style id of a Rustinel process stop (`map_to_sysmon_id`: action
/// code 2 maps to event id 5).
const PROCESS_EXIT_ID: u16 = 5;

/// The product an event's platform evaluates as.
pub fn product(platform: &str) -> &'static str {
    match platform {
        "linux" => "linux",
        "macos" => "macos",
        _ => "windows",
    }
}

/// Kind and routes of a Rustinel event.
pub fn rustinel(platform: &str, category: &str, event_id: u16, opcode: u8) -> (Kind, Vec<Route>) {
    let windows = product(platform) == "windows";
    match category {
        "Process" if event_id == PROCESS_EXIT_ID => (Kind::ProcessExit, vec![]),
        "Process" => (
            Kind::ProcessCreation,
            vec![Route::both("process_creation", "sysmon")],
        ),
        "ProcessAccess" => (Kind::ProcessAccess, vec![Route::category("process_access")]),
        "Network" => (
            Kind::NetworkConnection,
            vec![
                Route::both("network_connection", "sysmon"),
                Route::both("network", "connection"),
            ],
        ),
        "File" => (Kind::FileEvent, file_routes(event_id, opcode)),
        "Registry" => (Kind::RegistryEvent, registry_routes(opcode)),
        "Dns" => {
            let mut routes = if windows {
                vec![
                    Route::both("dns_query", "dns-client"),
                    Route::both("dns_query", "dns"),
                ]
            } else {
                vec![Route::both("dns_query", "sysmon")]
            };
            routes.push(Route::category("dns"));
            routes.push(Route::both("network", "dns"));
            (Kind::DnsQuery, routes)
        }
        "ImageLoad" => (Kind::ImageLoad, vec![Route::both("image_load", "sysmon")]),
        "DriverLoad" => (Kind::DriverLoad, vec![Route::both("driver_load", "sysmon")]),
        "RemoteThread" => (
            Kind::CreateRemoteThread,
            vec![Route::both("create_remote_thread", "sysmon")],
        ),
        "Scripting" => (Kind::PsScript, powershell("ps_script")),
        "PowerShellModule" => (Kind::PsModule, powershell("ps_module")),
        "PowerShellClassicStart" => (
            Kind::PsClassicStart,
            vec![Route::both("ps_classic_start", "powershell-classic")],
        ),
        "Wmi" if (5857..=5861).contains(&event_id) => (Kind::WmiEvent, vec![Route::service("wmi")]),
        "Wmi" => (Kind::WmiEvent, vec![Route::both("wmi_event", "wmi")]),
        "Service" => (
            Kind::ServiceCreation,
            vec![Route::both("service_creation", "system")],
        ),
        "Task" => (
            Kind::TaskCreation,
            vec![
                Route::both("task_creation", "taskscheduler"),
                Route::both("task_creation", "task scheduler"),
            ],
        ),
        "Security" => (Kind::Security, vec![Route::service("security")]),
        "Defender" => {
            let mut routes = vec![Route::service("windefend")];
            if matches!(event_id, 1116 | 1117) {
                routes.push(Route::category("antivirus"));
            }
            (Kind::Defender, routes)
        }
        "Application" => (Kind::Application, vec![Route::service("application")]),
        _ => (Kind::Other, vec![]),
    }
}

fn powershell(category: &'static str) -> Vec<Route> {
    vec![
        Route::both(category, "powershell"),
        Route::both(category, "powershell-classic"),
        Route::both(category, "microsoft-windows-powershell"),
    ]
}

/// File categories: the event id decides, then the action code.
fn file_routes(event_id: u16, opcode: u8) -> Vec<Route> {
    let by_id = match event_id {
        11 => Some(FileAction::Create),
        2 => Some(FileAction::Change),
        65 => Some(FileAction::Modify),
        23 => Some(FileAction::Delete),
        71 => Some(FileAction::Rename),
        _ => None,
    };
    let action = by_id.or(match opcode {
        64 => Some(FileAction::Create),
        2 => Some(FileAction::Change),
        65 | 80 => Some(FileAction::Modify),
        70 | 72 => Some(FileAction::Delete),
        71 => Some(FileAction::Rename),
        _ => None,
    });
    let event = Route::category("file_event");
    match action {
        Some(FileAction::Create) => vec![event, Route::category("file_create")],
        Some(FileAction::Change) => vec![event, Route::category("file_change")],
        Some(FileAction::Delete) => vec![Route::category("file_delete")],
        Some(FileAction::Rename) => vec![event, Route::category("file_rename")],
        Some(FileAction::Modify) | None => vec![event],
    }
}

enum FileAction {
    Create,
    Change,
    Modify,
    Delete,
    Rename,
}

fn registry_routes(opcode: u8) -> Vec<Route> {
    let event = Route::category("registry_event");
    match opcode {
        36 => vec![event, Route::category("registry_add")],
        38 | 41 => vec![event, Route::category("registry_delete")],
        39 => vec![event, Route::category("registry_set")],
        _ => vec![event],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn categories(routes: &[Route]) -> Vec<&'static str> {
        routes.iter().filter_map(|r| r.category).collect()
    }

    #[test]
    fn registry_set_opcode_routes_to_registry_set() {
        let (kind, routes) = rustinel("windows", "Registry", 13, 39);
        assert_eq!(kind, Kind::RegistryEvent);
        assert_eq!(categories(&routes), ["registry_event", "registry_set"]);
    }

    #[test]
    fn file_create_id_routes_to_file_create() {
        let (kind, routes) = rustinel("windows", "File", 11, 0);
        assert_eq!(kind, Kind::FileEvent);
        assert_eq!(categories(&routes), ["file_event", "file_create"]);
    }

    #[test]
    fn file_ids_take_precedence_over_opcodes() {
        let (_, routes) = rustinel("windows", "File", 23, 64);
        assert_eq!(categories(&routes), ["file_delete"]);
        let (_, routes) = rustinel("windows", "File", 0, 71);
        assert_eq!(categories(&routes), ["file_event", "file_rename"]);
    }

    #[test]
    fn process_exit_has_no_route() {
        let (kind, routes) = rustinel("windows", "Process", 5, 2);
        assert_eq!(kind, Kind::ProcessExit);
        assert!(routes.is_empty());
        let (kind, routes) = rustinel("windows", "Process", 1, 1);
        assert_eq!(kind, Kind::ProcessCreation);
        assert_eq!(routes, [Route::both("process_creation", "sysmon")]);
    }

    #[test]
    fn defender_detections_are_antivirus() {
        let (_, routes) = rustinel("windows", "Defender", 1116, 0);
        assert!(routes.contains(&Route::category("antivirus")));
        let (_, routes) = rustinel("windows", "Defender", 5007, 0);
        assert_eq!(routes, [Route::service("windefend")]);
    }

    #[test]
    fn unknown_categories_are_other() {
        assert_eq!(rustinel("linux", "AuthLog", 0, 0), (Kind::Other, vec![]));
    }
}
