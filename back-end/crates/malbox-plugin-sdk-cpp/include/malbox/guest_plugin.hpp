#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>

#include "../../generated/malbox_plugin.h"
#include <malbox/context.hpp>
#include <malbox/events.hpp>
#include <malbox/types.hpp>

namespace malbox {

/// Abstract base for all Malbox C++ plugins (host and guest).
///
/// Provides health_check with a default healthy-by-default implementation.
class PluginBase {
public:
    virtual ~PluginBase() = default;

    /// Return the current health status of the plugin.
    ///
    /// The runtime may call this periodically and on demand. The default
    /// implementation always reports healthy.
    virtual HealthStatus health_check() {
        return HealthStatus::ok();
    }
};

/// Abstract base for a guest plugin that runs inside a sandbox VM.
///
/// Guest plugins receive the detonation's DetonationStarted, SampleCreated
/// and DetonationStopped events through on_event, with the detonation task's
/// context. Derive from CreateProcess too to create the sample process.
/// All methods have default (no-op) implementations.
class GuestPlugin : public PluginBase {
public:
    /// Called once when the guest runtime starts.
    virtual void on_start(const std::unordered_map<std::string, std::string>& config) {
        (void)config;
    }

    /// Called once when the guest runtime shuts down.
    virtual void on_stop() {}

    /// Handle an event; switch on event.tag().
    ///
    /// On SampleCreated with event.sample().suspended set, the process has
    /// not run yet and is resumed after every plugin has returned, so this
    /// is the place to attach to it.
    virtual void on_event(const Context& ctx, const Event& event) {
        (void)ctx;
        (void)event;
    }
};

/// Job mixin: the guest plugin creates the sample process.
///
/// Derive a GuestPlugin from it too:
/// `class MyPlugin : public malbox::GuestPlugin, public malbox::CreateProcess`.
class CreateProcess {
public:
    virtual ~CreateProcess() = default;

    /// Create the sample process from the launch the SDK prepared: program,
    /// arguments, environment and working directory are decided, the plugin
    /// chooses how the process is created. Return the outcome if the plugin
    /// created the process, or std::nullopt to use the SDK's stock creator.
    virtual std::optional<LaunchOutcome> create_process(const Context& ctx, const PreparedLaunch& launch) = 0;

    /// Resume a suspended process this plugin created. Return true once
    /// resumed, false to use the SDK's stock resume; throw on error.
    virtual bool resume_process(const Context& ctx, uint32_t pid) {
        (void)ctx;
        (void)pid;
        return false;
    }
};

} // namespace malbox
