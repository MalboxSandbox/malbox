#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

#include <malbox/plugin.hpp>
#include "malbox_runtime_config.hpp"

class HelloPlugin final : public malbox::GuestPlugin {
public:
    void on_event(const malbox::Context& ctx, const malbox::Event& event) override {
        switch (event.tag()) {
        case malbox::EventTag::DetonationStarted:
            started(ctx);
            break;
        case malbox::EventTag::DetonationStopped:
            std::printf("[guest-cpp-hello] detonation stopped: %s\n",
                        event.stop_reason().c_str());
            break;
        default:
            break;
        }
    }

private:
    void started(const malbox::Context& ctx) {
        int32_t task_id = ctx.task().id();
        std::printf("[guest-cpp-hello] detonation started for task %d\n", task_id);

        ctx.progress(0.5, "processing");

        // Build a JSON result: {"message": "hello from C++", "task_id": <id>}
        std::string json = R"({"message": "hello from C++", "task_id": )"
                         + std::to_string(task_id) + "}";

        auto data = std::span<const uint8_t>{
            reinterpret_cast<const uint8_t*>(json.data()),
            json.size()
        };

        ctx.results().push(malbox::PluginResult::json("greeting", data));
    }
};

int main() {
    // plugin_meta and runtime_config are generated from plugin.toml.
    malbox::run_guest_plugin(
        std::make_unique<HelloPlugin>(),
        malbox::generated::plugin_meta,
        malbox::generated::runtime_config);
    return 0;
}
