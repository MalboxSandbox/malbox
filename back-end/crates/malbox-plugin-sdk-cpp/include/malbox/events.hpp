#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <malbox/catalogue.hpp>
#include <malbox/types.hpp>

namespace malbox {

/// Where a guest reboot stands.
enum class RebootPhase : uint8_t {
    /// The guest is about to reboot.
    Begin,
    /// The guest is back and its plugins are ready.
    Done,
};

/// An event delivered to on_event.
///
/// Holds its own copy of the C MalboxEvent, so it stays valid after the
/// callback returns. Accessors for payload fields the tag does not carry
/// return zero, empty or std::nullopt.
class Event {
public:
    /// Copy a C MalboxEvent, including the strings it points to.
    explicit Event(const MalboxEvent& c)
        : tag_(static_cast<EventTag>(c.tag)),
          id_(c.id),
          pid_(c.pid),
          suspended_(c.suspended),
          exit_code_(c.has_exit_code ? std::optional<int32_t>{c.exit_code} : std::nullopt),
          text_(c.text ? c.text : ""),
          source_(c.source ? c.source : ""),
          data_json_(c.data_json ? c.data_json : "") {}

    [[nodiscard]] EventTag tag() const noexcept { return tag_; }

    /// Task id (Task* events), else 0.
    [[nodiscard]] int32_t task_id() const noexcept { return is_task() ? id_ : 0; }
    /// Plugin id (Plugin* events), else 0.
    [[nodiscard]] int32_t plugin_id() const noexcept { return is_plugin() ? id_ : 0; }

    /// The sample's root process (SampleCreated).
    [[nodiscard]] SampleProcess sample() const {
        return SampleProcess{pid_, tag_ == EventTag::SampleCreated ? text_ : std::string{}, suspended_};
    }
    /// Process id (SampleCreated, ProcessExited), else 0.
    [[nodiscard]] uint32_t pid() const noexcept { return pid_; }
    /// Exit code (ProcessExited), when the guest reported one.
    [[nodiscard]] std::optional<int32_t> exit_code() const noexcept { return exit_code_; }
    /// Reboot phase (Reboot).
    [[nodiscard]] RebootPhase reboot_phase() const noexcept {
        return text_ == "done" ? RebootPhase::Done : RebootPhase::Begin;
    }
    /// Why the detonation ended (DetonationStopped), e.g. "timeout".
    [[nodiscard]] const std::string& stop_reason() const noexcept { return for_tag(EventTag::DetonationStopped, text_); }
    /// Kind of a custom event (Custom), e.g. "window.opened".
    [[nodiscard]] const std::string& custom_kind() const noexcept { return for_tag(EventTag::Custom, text_); }
    /// Plugin that published a custom event (Custom).
    [[nodiscard]] const std::string& custom_source() const noexcept { return for_tag(EventTag::Custom, source_); }
    /// Payload of a custom event as JSON text (Custom).
    [[nodiscard]] const std::string& custom_data_json() const noexcept { return for_tag(EventTag::Custom, data_json_); }

private:
    [[nodiscard]] bool is_task() const noexcept {
        return tag_ == EventTag::TaskCreated || tag_ == EventTag::TaskStarting
            || tag_ == EventTag::TaskCompleted || tag_ == EventTag::TaskFailed
            || tag_ == EventTag::TaskCanceled;
    }
    [[nodiscard]] bool is_plugin() const noexcept {
        return tag_ == EventTag::PluginStarted || tag_ == EventTag::PluginStopped;
    }
    [[nodiscard]] const std::string& for_tag(EventTag tag, const std::string& field) const noexcept {
        static const std::string empty;
        return tag_ == tag ? field : empty;
    }

    EventTag               tag_;
    int32_t                id_;
    uint32_t               pid_;
    bool                   suspended_;
    std::optional<int32_t> exit_code_;
    std::string            text_;
    std::string            source_;
    std::string            data_json_;
};

static_assert(sizeof(EventTag) == sizeof(MalboxEventTag), "EventTag size mismatch");

} // namespace malbox
