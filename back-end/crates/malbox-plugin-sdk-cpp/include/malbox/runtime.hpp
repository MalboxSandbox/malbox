#pragma once

#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <malbox/catalogue.hpp>
#include <malbox/error.hpp>
#include <malbox/types.hpp>
#include <malbox/events.hpp>
#include <malbox/guest_plugin.hpp>
#include <malbox/handlers.hpp>
#include <malbox/result.hpp>
#include <malbox/context.hpp>

namespace malbox {

/// Auto-collect rule: matching files are pushed as artifacts with `relation`.
///
/// `analyze`: -1 = relation default, 0 = false, 1 = true.
struct AutoCollectRule {
    std::vector<std::string>     include;
    std::vector<std::string>     exclude;
    ArtifactRelation             relation = ArtifactRelation::Extracted;
    int                          analyze = -1;
};

/// Auto-collection settings for a single directory.
struct AutoCollectConfig {
    bool                         enabled = false;
    std::vector<std::string>     include;
    std::vector<std::string>     exclude;
    std::uint64_t                max_file_size = 0;
    std::vector<AutoCollectRule> rules;
};

/// Runtime configuration baked into the plugin at build time. The listen
/// address, directories and TLS credentials come from the embedded
/// configuration block written into the binary at provisioning.
struct RuntimeConfig {
    std::size_t   stash_threshold_bytes = 0;
    std::uint64_t stash_ttl_secs = 0;
    std::string   log_filter;
    std::uint64_t analysis_timeout = 300;
    AutoCollectConfig auto_collect_artifacts;
    AutoCollectConfig auto_collect_external_logs;
};

namespace detail {

/// Report a caught exception as a callback return code, recording its
/// message, and the code of a malbox::Failure, as the last error so the runtime can report why the callback failed.
inline int32_t exception_rc() noexcept {
    try {
        throw;
    } catch (const malbox::Failure& e) {
        malbox_set_last_failure(to_snake(e.code()), e.what());
        return -1;
    } catch (const malbox::Error& e) {
        malbox_set_last_error(e.what());
        return e.code();
    } catch (const std::exception& e) {
        malbox_set_last_error(e.what());
        return -1;
    } catch (...) {
        malbox_set_last_error("callback threw a non-standard exception");
        return -1;
    }
}

// -------------------------------------------------------------------------
// Trampolines shared by host and guest plugins
// -------------------------------------------------------------------------

/// Trampoline for on_start(config).
///
/// Vtable signature: (void*, const char*const*, const char*const*, uintptr_t) -> i32
template <typename T>
inline int32_t trampoline_on_start(
    void*              plugin_ptr,
    const char* const* keys,
    const char* const* values,
    uintptr_t          count)
{
    auto* plugin = static_cast<T*>(plugin_ptr);
    try {
        std::unordered_map<std::string, std::string> cfg;
        cfg.reserve(count);
        for (uintptr_t i = 0; i < count; ++i) {
            cfg.emplace(keys[i] ? keys[i] : "", values[i] ? values[i] : "");
        }
        plugin->on_start(cfg);
        return 0;
    } catch (...) {
        return exception_rc();
    }
}

/// Trampoline for on_stop().
///
/// Vtable signature: (void*) -> i32
template <typename T>
inline int32_t trampoline_on_stop(void* plugin_ptr) {
    auto* plugin = static_cast<T*>(plugin_ptr);
    try {
        plugin->on_stop();
        return 0;
    } catch (...) {
        return exception_rc();
    }
}

/// Trampoline for on_event(ctx, event).
///
/// Vtable signature: (void*, const MalboxContext*, const MalboxEvent*) -> i32
template <typename T>
inline int32_t trampoline_on_event(
    void*                plugin_ptr,
    const MalboxContext* ctx_ptr,
    const MalboxEvent*   c_event)
{
    auto* plugin = static_cast<T*>(plugin_ptr);
    try {
        auto ctx = Context::from_borrowed(ctx_ptr);
        const Event event{*c_event};
        plugin->on_event(ctx, event);
        return 0;
    } catch (...) {
        return exception_rc();
    }
}

/// Trampoline for PluginBase::health_check.
///
/// Vtable signature: (void*, MalboxHealthStatus*) -> i32
template <typename T>
inline int32_t trampoline_health_check(
    void*                plugin_ptr,
    MalboxHealthStatus*  out_status)
{
    static thread_local std::string tl_reason;
    auto* plugin = static_cast<T*>(plugin_ptr);
    try {
        HealthStatus hs = plugin->health_check();
        tl_reason        = hs.reason;
        out_status->ready  = hs.ready;
        out_status->reason = tl_reason.c_str();
        return 0;
    } catch (const std::exception& e) {
        out_status->ready  = false;
        tl_reason          = e.what();
        out_status->reason = tl_reason.c_str();
        malbox_set_last_error(e.what());
        return -1;
    } catch (...) {
        out_status->ready  = false;
        tl_reason          = "health_check threw an exception";
        out_status->reason = tl_reason.c_str();
        return -1;
    }
}

// -------------------------------------------------------------------------
// Host plugin trampolines
// -------------------------------------------------------------------------

/// Trampoline for AnalyzeArtifact::analyze_artifact; plugin_ptr is a
/// HostPlugin that also derives from AnalyzeArtifact.
///
/// Vtable signature: (void*, const MalboxContext*, MalboxResultBuilder*) -> i32
///
/// The plugin pushes results via ctx.results().push() which calls into the
/// Rust runtime directly. The result builder is unused by the C++ layer but
/// kept in the vtable for ABI compatibility.
inline int32_t trampoline_analyze_artifact(
    void*                       plugin_ptr,
    const MalboxContext*        ctx_ptr,
    MalboxResultBuilder*        /*builder*/)
{
    auto* plugin = dynamic_cast<AnalyzeArtifact*>(static_cast<HostPlugin*>(plugin_ptr));
    try {
        auto ctx = Context::from_borrowed(ctx_ptr);
        plugin->analyze_artifact(ctx);
        return 0;
    } catch (...) {
        return exception_rc();
    }
}

/// Build a MalboxPluginVtable from a raw HostPlugin pointer. The
/// analyze_artifact slot is set only when the plugin derives from
/// AnalyzeArtifact.
inline MalboxPluginVtable build_vtable(HostPlugin* plugin_ptr) {
    MalboxPluginVtable vtable{};
    vtable.abi_version      = MALBOX_ABI_VERSION;
    vtable.plugin_ptr       = plugin_ptr;
    vtable.analyze_artifact = dynamic_cast<AnalyzeArtifact*>(plugin_ptr) ? &trampoline_analyze_artifact : nullptr;
    vtable.on_start         = &trampoline_on_start<HostPlugin>;
    vtable.on_stop          = &trampoline_on_stop<HostPlugin>;
    vtable.health_check     = &trampoline_health_check<HostPlugin>;
    vtable.on_event         = &trampoline_on_event<HostPlugin>;
    return vtable;
}

/// Convert a C++ PluginMeta to the C MalboxPluginMeta.
///
/// The returned struct borrows from the source PluginMeta's std::string
/// members, so the PluginMeta must outlive the returned C struct.
inline MalboxPluginMeta build_c_meta(const PluginMeta& meta) {
    MalboxPluginMeta c{};
    c.name        = meta.name.c_str();
    c.version     = meta.version.c_str();
    c.description = meta.description.empty() ? nullptr : meta.description.c_str();
    c.authors     = meta.authors.c_str();
    c.state       = static_cast<MalboxPluginState>(meta.state);
    c.execution   = static_cast<MalboxExecutionContext>(meta.execution);
    return c;
}

// -------------------------------------------------------------------------
// Guest plugin trampolines
// -------------------------------------------------------------------------

/// Trampoline for CreateProcess::create_process; plugin_ptr is a
/// GuestPlugin that also derives from CreateProcess.
///
/// Vtable signature: (void*, const MalboxContext*, const MalboxPreparedLaunch*,
/// out pid, out suspended) -> i32
/// Returns 0 when the plugin created the process, 2 to use the SDK stock
/// creator, another value on error.
inline int32_t trampoline_create_process(
    void* plugin_ptr,
    const MalboxContext* ctx_ptr,
    const MalboxPreparedLaunch* prepared,
    uint32_t* out_pid,
    bool* out_suspended)
{
    auto* plugin = dynamic_cast<CreateProcess*>(static_cast<GuestPlugin*>(plugin_ptr));
    try {
        auto ctx = Context::from_borrowed(ctx_ptr);
        PreparedLaunch launch;
        launch.program = prepared->program;
        launch.argv.assign(prepared->argv, prepared->argv + prepared->argc);
        launch.env.reserve(prepared->env_count);
        for (uintptr_t i = 0; i < prepared->env_count; ++i) {
            launch.env.emplace_back(prepared->env_keys[i], prepared->env_values[i]);
        }
        launch.cwd          = prepared->cwd;
        launch.command_line = prepared->command_line;
        launch.suspended    = prepared->suspended;
        const std::optional<LaunchOutcome> outcome = plugin->create_process(ctx, launch);
        if (!outcome) return 2;
        *out_pid       = outcome->pid;
        *out_suspended = outcome->suspended;
        return 0;
    } catch (...) {
        return exception_rc();
    }
}

/// Trampoline for CreateProcess::resume_process.
///
/// Vtable signature: (void*, const MalboxContext*, uint32_t) -> i32
/// Returns 0 when the plugin resumed the process, 2 to use the SDK stock
/// resume, another value on error.
inline int32_t trampoline_resume_process(
    void* plugin_ptr,
    const MalboxContext* ctx_ptr,
    uint32_t pid)
{
    auto* plugin = dynamic_cast<CreateProcess*>(static_cast<GuestPlugin*>(plugin_ptr));
    try {
        auto ctx = Context::from_borrowed(ctx_ptr);
        return plugin->resume_process(ctx, pid) ? 0 : 2;
    } catch (...) {
        return exception_rc();
    }
}

/// Build a MalboxGuestPluginVtable from a raw GuestPlugin pointer. The
/// create_process and resume_process slots are set only when the plugin
/// derives from CreateProcess.
inline MalboxGuestPluginVtable build_guest_vtable(GuestPlugin* plugin_ptr) {
    const bool creates = dynamic_cast<CreateProcess*>(plugin_ptr) != nullptr;
    MalboxGuestPluginVtable vtable{};
    vtable.abi_version    = MALBOX_ABI_VERSION;
    vtable.plugin_ptr     = plugin_ptr;
    vtable.on_start       = &trampoline_on_start<GuestPlugin>;
    vtable.on_stop        = &trampoline_on_stop<GuestPlugin>;
    vtable.on_event       = &trampoline_on_event<GuestPlugin>;
    vtable.create_process = creates ? &trampoline_create_process : nullptr;
    vtable.resume_process = creates ? &trampoline_resume_process : nullptr;
    vtable.health_check   = &trampoline_health_check<GuestPlugin>;
    return vtable;
}

} // namespace detail

// -------------------------------------------------------------------------
// Public entry points
// -------------------------------------------------------------------------

/// Start the IPC-based host-plugin runtime.
///
/// This function blocks until the runtime shuts down. Call it from main().
/// Throws malbox::Error on failure.
inline void run_host_plugin(std::unique_ptr<HostPlugin> plugin, const PluginMeta& meta) {
    MalboxPluginVtable vtable = detail::build_vtable(plugin.get());
    MalboxPluginMeta   c_meta = detail::build_c_meta(meta);
    detail::check_rc(malbox_run_host_plugin(vtable, c_meta));
}

/// Start the gRPC-based guest-plugin runtime.
///
/// This function blocks until the runtime shuts down. Call it from main().
/// Throws malbox::Error on failure.
inline void run_guest_plugin(
    std::unique_ptr<GuestPlugin> plugin,
    const PluginMeta&            meta,
    const RuntimeConfig&         config)
{
    MalboxGuestPluginVtable vtable = detail::build_guest_vtable(plugin.get());
    MalboxPluginMeta        c_meta = detail::build_c_meta(meta);

    // Convert std::vector<std::string> include/exclude to raw C arrays.
    // Keep the CString-like storage alive for the duration of the FFI call.
    auto make_c_ptrs = [](const std::vector<std::string>& strings)
        -> std::pair<std::vector<const char*>, std::size_t>
    {
        std::vector<const char*> ptrs;
        ptrs.reserve(strings.size());
        for (const auto& s : strings) {
            ptrs.push_back(s.c_str());
        }
        return {ptrs, strings.size()};
    };

    auto [art_inc_ptrs, art_inc_count] = make_c_ptrs(config.auto_collect_artifacts.include);
    auto [art_exc_ptrs, art_exc_count] = make_c_ptrs(config.auto_collect_artifacts.exclude);
    auto [log_inc_ptrs, log_inc_count] = make_c_ptrs(config.auto_collect_external_logs.include);
    auto [log_exc_ptrs, log_exc_count] = make_c_ptrs(config.auto_collect_external_logs.exclude);

    // Per-rule pattern pointer storage; must outlive the FFI call.
    struct RuleStorage {
        std::vector<std::vector<const char*>> includes;
        std::vector<std::vector<const char*>> excludes;
        std::vector<MalboxAutoCollectRule>    rules;
    };
    auto make_c_rules = [&make_c_ptrs](const std::vector<AutoCollectRule>& rules) {
        RuleStorage st;
        st.includes.reserve(rules.size());
        st.excludes.reserve(rules.size());
        st.rules.reserve(rules.size());
        for (const auto& r : rules) {
            st.includes.push_back(make_c_ptrs(r.include).first);
            st.excludes.push_back(make_c_ptrs(r.exclude).first);
        }
        for (std::size_t i = 0; i < rules.size(); ++i) {
            MalboxAutoCollectRule c{};
            c.include       = st.includes[i].empty() ? nullptr : st.includes[i].data();
            c.include_count = st.includes[i].size();
            c.exclude       = st.excludes[i].empty() ? nullptr : st.excludes[i].data();
            c.exclude_count = st.excludes[i].size();
            c.relation      = static_cast<int32_t>(rules[i].relation);
            c.analyze       = rules[i].analyze;
            st.rules.push_back(c);
        }
        return st;
    };
    RuleStorage art_rules = make_c_rules(config.auto_collect_artifacts.rules);
    RuleStorage log_rules = make_c_rules(config.auto_collect_external_logs.rules);

    MalboxAutoCollectConfig c_art{};
    c_art.enabled       = config.auto_collect_artifacts.enabled;
    c_art.include       = art_inc_ptrs.empty() ? nullptr : art_inc_ptrs.data();
    c_art.include_count = art_inc_count;
    c_art.exclude       = art_exc_ptrs.empty() ? nullptr : art_exc_ptrs.data();
    c_art.exclude_count = art_exc_count;
    c_art.max_file_size = config.auto_collect_artifacts.max_file_size;
    c_art.rules         = art_rules.rules.empty() ? nullptr : art_rules.rules.data();
    c_art.rule_count    = art_rules.rules.size();

    MalboxAutoCollectConfig c_log{};
    c_log.enabled       = config.auto_collect_external_logs.enabled;
    c_log.include       = log_inc_ptrs.empty() ? nullptr : log_inc_ptrs.data();
    c_log.include_count = log_inc_count;
    c_log.exclude       = log_exc_ptrs.empty() ? nullptr : log_exc_ptrs.data();
    c_log.exclude_count = log_exc_count;
    c_log.max_file_size = config.auto_collect_external_logs.max_file_size;
    c_log.rules         = log_rules.rules.empty() ? nullptr : log_rules.rules.data();
    c_log.rule_count    = log_rules.rules.size();

    MalboxGuestRuntimeConfig c_config{};
    c_config.stash_threshold_bytes      = config.stash_threshold_bytes;
    c_config.stash_ttl_secs             = config.stash_ttl_secs;
    c_config.log_filter                 = config.log_filter.c_str();
    c_config.analysis_timeout           = config.analysis_timeout;
    c_config.auto_collect_artifacts     = c_art;
    c_config.auto_collect_external_logs = c_log;

    const int32_t rc = malbox_run_guest_plugin(vtable, c_meta, c_config);
    // An unconfigured binary (not provisioned) exits quietly, like the Rust SDK.
    if (rc == -2) {
        std::exit(2);
    }
    detail::check_rc(rc);
}

/// Run a plugin through a synthetic test lifecycle without starting any transport.
///
/// Useful in plugin unit tests.
/// Throws malbox::Error on failure.
inline void test_run_plugin(
    std::unique_ptr<HostPlugin>  plugin,
    int32_t                      task_id,
    const char*              sample_path,
    const std::unordered_map<std::string, std::string>& config = {})
{
    std::vector<const char*> keys, values;
    keys.reserve(config.size());
    values.reserve(config.size());
    for (const auto& [k, v] : config) {
        keys.push_back(k.c_str());
        values.push_back(v.c_str());
    }

    MalboxTestConfig cfg{};
    cfg.task_id      = task_id;
    cfg.sample_path  = sample_path;
    cfg.config_keys   = keys.empty()   ? nullptr : keys.data();
    cfg.config_values = values.empty() ? nullptr : values.data();
    cfg.config_count  = static_cast<uintptr_t>(config.size());

    MalboxPluginVtable vtable = detail::build_vtable(plugin.get());
    detail::check_rc(malbox_test_run_plugin(vtable, cfg));
}

} // namespace malbox
