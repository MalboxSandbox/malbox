#include <malbox/plugin.hpp>
#include <malbox/report.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    // Enum size checks
    static_assert(sizeof(malbox::PluginState) == 1);
    static_assert(sizeof(malbox::ExecutionContext) == 1);
    static_assert(sizeof(malbox::EventTag) == sizeof(int32_t));

    // PluginMeta construction (std::string fields)
    malbox::PluginMeta meta{
        .name = "test-plugin",
        .version = "1.0.0",
        .description = "A test plugin",
        .authors = "Test",
        .state = malbox::PluginState::Ephemeral,
        .execution = malbox::ExecutionContext::Parallel,
    };
    assert(!meta.name.empty());
    assert(meta.version == "1.0.0");

    // Launch types
    static_assert(sizeof(malbox::SampleProcess::pid) == sizeof(uint32_t));
    static_assert(sizeof(malbox::LaunchOutcome::pid) == sizeof(uint32_t));
    malbox::SampleProcess sample{.pid = 7, .image = "sample.exe", .suspended = true};
    assert(sample.image == "sample.exe");

    // A creator's create_process receives the launch the SDK prepared, in order.
    struct Recorder : malbox::GuestPlugin, malbox::CreateProcess {
        malbox::PreparedLaunch seen;
        std::optional<malbox::LaunchOutcome> create_process(
            const malbox::Context&, const malbox::PreparedLaunch& launch) override {
            seen = launch;
            return malbox::LaunchOutcome{.pid = 7, .suspended = launch.suspended};
        }
    } recorder;
    const char* argv[] = {"rundll32.exe", "s.dll,Run"};
    const char* keys[] = {"A", "B"};
    const char* values[] = {"1", "2"};
    const MalboxPreparedLaunch prepared{
        .program = "C:\\Windows\\System32\\rundll32.exe",
        .argv = argv,
        .argc = 2,
        .env_keys = keys,
        .env_values = values,
        .env_count = 2,
        .cwd = "C:\\work",
        .command_line = "\"rundll32.exe\" s.dll,Run",
        .suspended = true,
    };
    uint32_t pid = 0;
    bool suspended = false;
    const MalboxGuestPluginVtable recorder_vtable = malbox::detail::build_guest_vtable(&recorder);
    assert(recorder_vtable.create_process != nullptr && recorder_vtable.resume_process != nullptr);
    assert(recorder_vtable.create_process(recorder_vtable.plugin_ptr, nullptr, &prepared, &pid, &suspended) == 0);
    assert(pid == 7 && suspended);
    assert(recorder.seen.program == prepared.program);
    assert(recorder.seen.argv.size() == 2 && recorder.seen.argv[1] == "s.dll,Run");
    assert(recorder.seen.env.size() == 2 && recorder.seen.env[1].first == "B");
    assert(recorder.seen.env[1].second == "2");
    assert(recorder.seen.cwd == "C:\\work");
    assert(recorder.seen.command_line == prepared.command_line);
    // resume_process is not overridden: the stock resume.
    assert(recorder_vtable.resume_process(recorder_vtable.plugin_ptr, nullptr, 7) == 2);

    // A creator returning std::nullopt asks for the stock creator.
    struct Deferring : malbox::GuestPlugin, malbox::CreateProcess {
        std::optional<malbox::LaunchOutcome> create_process(
            const malbox::Context&, const malbox::PreparedLaunch&) override {
            return std::nullopt;
        }
        bool resume_process(const malbox::Context&, uint32_t pid) override {
            if (pid == 0) throw std::runtime_error("no such process");
            return true;
        }
    } deferring;
    const MalboxGuestPluginVtable deferring_vtable = malbox::detail::build_guest_vtable(&deferring);
    assert(deferring_vtable.create_process(deferring_vtable.plugin_ptr, nullptr, &prepared, &pid, &suspended) == 2);
    assert(deferring_vtable.resume_process(deferring_vtable.plugin_ptr, nullptr, 7) == 0);
    assert(deferring_vtable.resume_process(deferring_vtable.plugin_ptr, nullptr, 0) == -1);

    // A plugin without the CreateProcess mixin does not create processes.
    struct Plain : malbox::GuestPlugin {} plain;
    const MalboxGuestPluginVtable plain_vtable = malbox::detail::build_guest_vtable(&plain);
    assert(plain_vtable.create_process == nullptr && plain_vtable.resume_process == nullptr);
    assert(plain_vtable.on_event != nullptr);

    // ErrorKind values
    static_assert(static_cast<int32_t>(malbox::ErrorKind::Unknown) == -1);

    // HealthStatus
    auto ok = malbox::HealthStatus::ok();
    assert(ok.ready == true);

    auto bad = malbox::HealthStatus::not_ready("broken");
    assert(bad.ready == false);
    assert(bad.reason == "broken");

    // Events copy the C struct, strings included.
    MalboxEvent c_task{};
    c_task.tag = MALBOX_EVENT_TAG_TASK_CREATED;
    c_task.id = 42;
    const malbox::Event task_evt{c_task};
    assert(task_evt.tag() == malbox::EventTag::TaskCreated);
    assert(task_evt.task_id() == 42 && task_evt.plugin_id() == 0);

    std::string image = "sample.exe";
    MalboxEvent c_sample{};
    c_sample.tag = MALBOX_EVENT_TAG_SAMPLE_CREATED;
    c_sample.pid = 7;
    c_sample.suspended = true;
    c_sample.text = image.c_str();
    const malbox::Event sample_evt{c_sample};
    image = "overwritten";
    assert(sample_evt.tag() == malbox::EventTag::SampleCreated);
    assert(sample_evt.sample().pid == 7 && sample_evt.sample().suspended);
    assert(sample_evt.sample().image == "sample.exe");

    MalboxEvent c_exit{};
    c_exit.tag = MALBOX_EVENT_TAG_PROCESS_EXITED;
    c_exit.pid = 9;
    c_exit.has_exit_code = true;
    c_exit.exit_code = -3;
    const malbox::Event exit_evt{c_exit};
    assert(exit_evt.pid() == 9 && exit_evt.exit_code() == -3);
    c_exit.has_exit_code = false;
    assert(!malbox::Event{c_exit}.exit_code().has_value());

    // Tags after the retired 7-11 keep their C ABI numbers.
    static_assert(static_cast<int32_t>(malbox::EventTag::ConfigReloaded) == 12);
    static_assert(static_cast<int32_t>(malbox::ArtifactRelation::Output) == 7);
    MalboxEvent c_reload{};
    c_reload.tag = MALBOX_EVENT_TAG_CONFIG_RELOADED;
    const malbox::Event reload_evt{c_reload};
    assert(reload_evt.tag() == malbox::EventTag::ConfigReloaded);
    assert(reload_evt.task_id() == 0 && reload_evt.plugin_id() == 0);

    // Generated indicator kinds keep their dotted wire names.
    using malbox::report::IndicatorKind;
    assert(std::strcmp(malbox::report::to_dotted(IndicatorKind::NetworkIpv4), "network.ipv4") == 0);
    assert(std::strcmp(malbox::report::to_dotted(IndicatorKind::FilePeImphash), "file.pe.imphash") == 0);

    MalboxEvent c_reboot{};
    c_reboot.tag = MALBOX_EVENT_TAG_REBOOT;
    c_reboot.text = "done";
    assert(malbox::Event{c_reboot}.reboot_phase() == malbox::RebootPhase::Done);

    MalboxEvent c_stop{};
    c_stop.tag = MALBOX_EVENT_TAG_DETONATION_STOPPED;
    c_stop.text = "timeout";
    assert(malbox::Event{c_stop}.stop_reason() == "timeout");
    assert(malbox::Event{c_stop}.custom_kind().empty());

    MalboxEvent c_custom{};
    c_custom.tag = MALBOX_EVENT_TAG_CUSTOM;
    c_custom.text = "window.opened";
    c_custom.source = "clicker";
    c_custom.data_json = "{\"title\":\"Setup\"}";
    const malbox::Event custom_evt{c_custom};
    assert(custom_evt.custom_kind() == "window.opened");
    assert(custom_evt.custom_source() == "clicker");
    assert(custom_evt.custom_data_json() == "{\"title\":\"Setup\"}");
    assert(custom_evt.stop_reason().empty());

    std::printf("test_types: all assertions passed\n");
    return 0;
}
