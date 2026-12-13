#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include "../../generated/malbox_plugin.h"

namespace malbox {

/// C++ mirror of MalboxPluginState.
enum class PluginState : uint8_t {
    Persistent = 0, // MALBOX_PLUGIN_STATE_PERSISTENT
    Ephemeral  = 1, // MALBOX_PLUGIN_STATE_EPHEMERAL
    Scoped     = 2, // MALBOX_PLUGIN_STATE_SCOPED
};

/// C++ mirror of MalboxExecutionContext.
enum class ExecutionContext : uint8_t {
    Exclusive    = 0, // MALBOX_EXECUTION_CONTEXT_EXCLUSIVE
    Sequential   = 1, // MALBOX_EXECUTION_CONTEXT_SEQUENTIAL
    Parallel     = 2, // MALBOX_EXECUTION_CONTEXT_PARALLEL
    Unrestricted = 3, // MALBOX_EXECUTION_CONTEXT_UNRESTRICTED
};

static_assert(sizeof(PluginState)      == sizeof(MalboxPluginState),
              "PluginState size mismatch with C enum");
static_assert(sizeof(ExecutionContext) == sizeof(MalboxExecutionContext),
              "ExecutionContext size mismatch with C enum");

// Sanity-check that the numeric values match the C enum values.
static_assert(static_cast<uint8_t>(PluginState::Persistent)    == 0u);
static_assert(static_cast<uint8_t>(PluginState::Ephemeral)     == 1u);
static_assert(static_cast<uint8_t>(PluginState::Scoped)        == 2u);
static_assert(static_cast<uint8_t>(ExecutionContext::Exclusive)    == 0u);
static_assert(static_cast<uint8_t>(ExecutionContext::Sequential)   == 1u);
static_assert(static_cast<uint8_t>(ExecutionContext::Parallel)     == 2u);
static_assert(static_cast<uint8_t>(ExecutionContext::Unrestricted) == 3u);

/// The sample's root process, as announced by the daemon.
struct SampleProcess {
    /// Process id in the guest.
    uint32_t    pid;
    /// Program the process was started from.
    std::string image;
    /// Whether the process is still suspended.
    bool        suspended;
};

/// What a guest plugin's `create_process` is asked to create, prepared by the SDK from the
/// daemon's launch spec exactly as the stock launch helper prepares it: the
/// plugin decides only how the process is created. Strings are UTF-8 on
/// Windows and the raw bytes elsewhere.
struct PreparedLaunch {
    /// Absolute path of the executable file to run.
    std::string                                      program;
    /// The arguments the process receives; argv[0] is the program as the
    /// detonation package named it.
    std::vector<std::string>                         argv;
    /// The complete environment, sorted by name.
    std::vector<std::pair<std::string, std::string>> env;
    /// Absolute working directory.
    std::string                                      cwd;
    /// The arguments quoted into one command line for CreateProcessW
    /// (Windows); empty elsewhere.
    std::string                                      command_line;
    /// Create the process suspended; the daemon resumes it later.
    bool                                             suspended = false;
};

/// A process a guest plugin's `create_process` created.
struct LaunchOutcome {
    /// Process id in the guest.
    uint32_t pid;
    /// Whether the process is still suspended and needs a resume.
    bool     suspended;
};

/// Metadata describing a plugin. Mirrors MalboxPluginMeta.
///
/// All std::string fields are owned. The struct is converted to the
/// C MalboxPluginMeta (which uses const char*) at runtime entry.
struct PluginMeta {
    std::string     name;
    std::string     version;
    std::string     description;
    std::string     authors;
    PluginState     state         = PluginState::Ephemeral;
    ExecutionContext execution    = ExecutionContext::Exclusive;
};

/// Health status returned by a plugin's health_check callback.
struct HealthStatus {
    bool        ready;
    std::string reason;

    /// Construct a healthy status.
    [[nodiscard]] static HealthStatus ok() {
        return HealthStatus{true, {}};
    }

    /// Construct an unhealthy status with the given reason.
    [[nodiscard]] static HealthStatus not_ready(const char* reason) {
        return HealthStatus{false, reason ? reason : ""};
    }
};

} // namespace malbox
