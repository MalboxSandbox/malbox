#include <malbox/plugin.hpp>
#include <cassert>
#include <cstdio>
#include <atomic>

static std::atomic<int> start_count{0};
static std::atomic<int> analyze_count{0};
static std::atomic<int> event_count{0};
static std::atomic<int> stop_count{0};
static std::atomic<int> health_count{0};

class TestPlugin : public malbox::HostPlugin, public malbox::AnalyzeArtifact {
public:
    void on_start(const std::unordered_map<std::string, std::string>& config) override {
        start_count++;
        assert(config.size() == 2);
        assert(config.at("key") == "value");
    }

    void analyze_artifact(const malbox::Context& ctx) override {
        analyze_count++;
        assert(ctx.task().id() == 42);
        assert(ctx.task().params_json() ==
               R"({"enabled":false,"items":["a","b"],"label":"say \"hi\"","limit":-7})");
#ifdef MALBOX_HAS_NLOHMANN_JSON
        const auto params = ctx.task().params();
        assert(params.at("enabled").get<bool>() == false);
        assert(params.at("limit").get<int64_t>() == -7);
        assert(params.at("label").get<std::string>() == "say \"hi\"");
        assert(params.at("items").get<std::vector<std::string>>() ==
               (std::vector<std::string>{"a", "b"}));
#endif
        ctx.progress(0.5, "halfway");
        std::string json = R"({"status": "ok"})";
        auto data = std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(json.data()), json.size());
        ctx.results().push(malbox::PluginResult::json("result", data));
    }

    void on_event(const malbox::Context&, const malbox::Event& event) override {
        event_count++;
        assert(event.tag() == malbox::EventTag::ConfigReloaded);
    }

    void on_stop() override {
        stop_count++;
    }

    malbox::HealthStatus health_check() override {
        health_count++;
        return malbox::HealthStatus::ok();
    }
};

// A plugin that only receives events.
class Listener : public malbox::HostPlugin {};

// A plugin that fails its task with a code.
class Failing : public malbox::HostPlugin, public malbox::AnalyzeArtifact {
public:
    void analyze_artifact(const malbox::Context&) override {
        throw malbox::Failure{malbox::FailureCode::Configuration, "no rules installed"};
    }
};

int main() {
    // The analyze_artifact slot follows the AnalyzeArtifact mixin.
    TestPlugin analyzer;
    assert(malbox::detail::build_vtable(&analyzer).analyze_artifact != nullptr);
    Listener listener;
    assert(malbox::detail::build_vtable(&listener).analyze_artifact == nullptr);

    auto plugin = std::make_unique<TestPlugin>();
    // Use test_run_plugin to exercise the full lifecycle.
    // Sequence: on_start -> analyze_artifact -> health_check -> on_event -> on_stop
    malbox::test_run_plugin(std::move(plugin), 42, "/tmp/sample.bin",
        {{"key", "value"},
         {"malbox.params",
          R"({"enabled":false,"items":["a","b"],"label":"say \"hi\"","limit":-7})"}});

    assert(start_count == 1);
    assert(analyze_count == 1);
    assert(health_count == 1);
    assert(event_count == 1);
    assert(stop_count == 1);

    // A plugin without jobs runs the same lifecycle.
    malbox::test_run_plugin(std::make_unique<Listener>(), 1, "/tmp/sample.bin");

    // A thrown Failure fails the task with its own message.
    bool failed = false;
    try {
        malbox::test_run_plugin(std::make_unique<Failing>(), 1, "/tmp/sample.bin");
    } catch (const malbox::Error& e) {
        failed = std::string{e.what()} == "analyze_artifact failed: no rules installed";
    }
    assert(failed);

    std::printf("test_plugin: all assertions passed\n");
    return 0;
}
