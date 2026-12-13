#pragma once

#include <string>
#include <unordered_map>
#include <malbox/events.hpp>
#include <malbox/context.hpp>
#include <malbox/guest_plugin.hpp>
#include <malbox/types.hpp>

namespace malbox {

/// Abstract base class for a host-side Malbox C++ plugin.
///
/// Every plugin receives events through on_event. On top of that it does
/// jobs: derive from a job mixin (AnalyzeArtifact) for each job the plugin
/// does. All methods have default (no-op) implementations.
///
/// ## Thread Safety
/// The runtime guarantees that only one callback is active at a time (unless
/// ExecutionContext::Parallel is chosen). Plugin authors should still protect
/// any shared mutable state with appropriate synchronisation primitives when
/// using the parallel context.
class HostPlugin : public PluginBase {
public:
    /// Called once before the plugin begins accepting tasks.
    ///
    /// @param config  Key/value configuration passed at plugin startup.
    virtual void on_start(const std::unordered_map<std::string, std::string>& config) {
        (void)config;
    }

    /// Called once after the plugin finishes accepting tasks.
    virtual void on_stop() {}

    /// Handle an event: system events (task and plugin lifecycle,
    /// configuration reloads) and, while the plugin takes part in a
    /// detonation, the detonation's events.
    ///
    /// @param ctx    The detonation task's context for detonation events, a
    ///               plugin-level context (no task, no results) otherwise.
    /// @param event  The event; switch on event.tag().
    virtual void on_event(const Context& ctx, const Event& event) {
        (void)ctx;
        (void)event;
    }
};

/// Job mixin: the plugin analyzes artifacts.
///
/// Derive a HostPlugin from it too:
/// `class MyPlugin : public malbox::HostPlugin, public malbox::AnalyzeArtifact`.
class AnalyzeArtifact {
public:
    virtual ~AnalyzeArtifact() = default;

    /// Analyze one artifact.
    ///
    /// Push results via ctx.results().push() during execution. The runtime
    /// sends a final marker automatically once this method returns.
    virtual void analyze_artifact(const Context& ctx) = 0;
};

} // namespace malbox
