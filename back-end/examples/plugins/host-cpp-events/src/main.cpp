// A host plugin that follows detonations through their events.
//
// Listed in a detonation's `plugins`, a C++ host plugin receives the
// detonation's events through on_event with the detonation task's context.
// This one annotates the detonation timeline with ctx.note as things
// happen, and when the detonation stops pushes a JSON summary of what it
// saw: the sample process, its exit, guest reboots and the custom events
// other plugins published (e.g. guest-cpp-process-creator's
// "process-creator.spawned" / "process-creator.exited").
//
// It does no job (no AnalyzeArtifact), so the daemon never plans it as an
// artifact analyser; it only takes part in the detonations that list it.

#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <malbox/plugin.hpp>
#include "malbox_runtime_config.hpp"

namespace {

/// Append `s` to `out` as a JSON string literal.
void append_json_string(std::string& out, std::string_view s) {
    out += '"';
    for (const char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[7];
                std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out += c;
            }
        }
    }
    out += '"';
}

std::string optional_json(const std::optional<int32_t>& v) {
    return v ? std::to_string(*v) : "null";
}

/// A custom event another plugin published into the detonation.
struct CustomEvent {
    std::string source;
    std::string kind;
    std::string data_json;  // already JSON: embedded as-is
};

/// What one detonation's events reported so far.
struct Detonation {
    std::optional<malbox::SampleProcess> sample;
    std::vector<uint32_t>                exited_pids;
    std::optional<int32_t>               sample_exit_code;
    uint32_t                             reboots = 0;
    std::vector<CustomEvent>             custom;

    [[nodiscard]] std::string to_json(const std::string& stop_reason) const {
        std::string json = R"({"sample":)";
        if (sample) {
            json += R"({"pid":)" + std::to_string(sample->pid) + R"(,"image":)";
            append_json_string(json, sample->image);
            json += R"(,"created_suspended":)";
            json += sample->suspended ? "true" : "false";
            json += "}";
        } else {
            json += "null";
        }
        json += R"(,"sample_exit_code":)" + optional_json(sample_exit_code);
        json += R"(,"exited_pids":[)";
        for (std::size_t i = 0; i < exited_pids.size(); ++i) {
            if (i) json += ',';
            json += std::to_string(exited_pids[i]);
        }
        json += R"(],"reboots":)" + std::to_string(reboots);
        json += R"(,"custom_events":[)";
        for (std::size_t i = 0; i < custom.size(); ++i) {
            if (i) json += ',';
            json += R"({"source":)";
            append_json_string(json, custom[i].source);
            json += R"(,"kind":)";
            append_json_string(json, custom[i].kind);
            json += R"(,"data":)";
            json += custom[i].data_json.empty() ? "null" : custom[i].data_json;
            json += "}";
        }
        json += R"(],"stop_reason":)";
        append_json_string(json, stop_reason);
        json += "}";
        return json;
    }
};

class EventsPlugin final : public malbox::HostPlugin {
public:
    void on_event(const malbox::Context& ctx, const malbox::Event& event) override {
        switch (event.tag()) {
        case malbox::EventTag::DetonationStarted:
            with_detonation(ctx, [](Detonation&) {});
            ctx.note("following the detonation");
            break;

        case malbox::EventTag::SampleCreated: {
            const auto sample = event.sample();
            with_detonation(ctx, [&](Detonation& d) { d.sample = sample; });
            // Suspended: the sample has not run a single instruction yet and
            // is resumed once every plugin has returned from this event.
            ctx.note(("sample " + sample.image + " started as pid " + std::to_string(sample.pid)
                      + (sample.suspended ? " (suspended)" : "")).c_str());
            break;
        }

        case malbox::EventTag::ProcessExited: {
            const uint32_t pid = event.pid();
            const auto code = event.exit_code();
            with_detonation(ctx, [&](Detonation& d) {
                d.exited_pids.push_back(pid);
                if (d.sample && d.sample->pid == pid) d.sample_exit_code = code;
            });
            ctx.note(("pid " + std::to_string(pid) + " exited"
                      + (code ? " with code " + std::to_string(*code) : std::string{}))
                         .c_str());
            break;
        }

        case malbox::EventTag::Reboot:
            if (event.reboot_phase() == malbox::RebootPhase::Done) {
                with_detonation(ctx, [](Detonation& d) { ++d.reboots; });
                ctx.note("guest is back after a reboot");
            }
            break;

        case malbox::EventTag::Custom: {
            // Every plugin in the detonation receives every custom event,
            // including its own; this plugin publishes none.
            CustomEvent custom{event.custom_source(), event.custom_kind(), event.custom_data_json()};
            ctx.note((custom.source + " reported " + custom.kind).c_str());
            with_detonation(ctx, [&](Detonation& d) { d.custom.push_back(std::move(custom)); });
            break;
        }

        case malbox::EventTag::DetonationStopped:
            finish(ctx, event.stop_reason());
            break;

        default:
            // System events (task and plugin lifecycle, config reloads)
            // arrive here too, with a plugin-level context: ignore them.
            break;
        }
    }

private:
    /// Run `f` on the state of the detonation `ctx` belongs to. Detonations
    /// of different tasks may run at once (execution = "unrestricted").
    template <typename F>
    void with_detonation(const malbox::Context& ctx, F&& f) {
        const int32_t task_id = ctx.task().id();
        std::lock_guard lock{mu_};
        f(detonations_[task_id]);
    }

    void finish(const malbox::Context& ctx, const std::string& stop_reason) {
        const int32_t task_id = ctx.task().id();
        Detonation d;
        {
            std::lock_guard lock{mu_};
            if (auto it = detonations_.find(task_id); it != detonations_.end()) {
                d = std::move(it->second);
                detonations_.erase(it);
            }
        }
        ctx.note(("detonation stopped: " + stop_reason).c_str());

        // Results pushed from a detonation event belong to the detonation job.
        const std::string json = d.to_json(stop_reason);
        ctx.results().push(malbox::PluginResult::json(
            "detonation_summary",
            std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(json.data()), json.size()}));
    }

    std::mutex                              mu_;
    std::unordered_map<int32_t, Detonation> detonations_;
};

}  // namespace

int main() {
    // plugin_meta is generated from plugin.toml. Run with --describe, the
    // binary prints its jobs (none) for the daemon's plugin scan and exits.
    malbox::run_host_plugin(std::make_unique<EventsPlugin>(), malbox::generated::plugin_meta);
    return 0;
}
