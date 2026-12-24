#pragma once

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <malbox/catalogue.hpp>
#include <malbox/error.hpp>
#include <malbox/result.hpp>
#include <malbox/types.hpp>

extern "C" {
MalboxContext* malbox_context_clone(const MalboxContext* ctx);
void malbox_context_drop(MalboxContext* ctx);
}

namespace malbox {

/// Options for ResultSink::push_artifact / push_artifact_file.
///
/// `analyze`: -1 = relation default, 0 = keep stored only, 1 = request analysis.
struct ArtifactOpts {
    ArtifactRelation relation = ArtifactRelation::Extracted;
    int analyze = -1;
    bool allow_dynamic_recursion = false;
};

// Forward declarations
class TaskInfo;
class ResultSink;

/// Ref-counted handle to the runtime context for the current task.
///
/// Copyable and thread-safe. Clone it to share with background threads -
/// the underlying Rust Arc keeps the context alive. The runtime closes the
/// result channel after on_stop; late pushes return an error.
class Context {
public:
    /// Wrap an already-cloned (owned) MalboxContext pointer.
    /// Takes ownership - will call malbox_context_drop on destruction.
    explicit Context(MalboxContext* owned_ptr) noexcept : ptr_(owned_ptr) {}

    /// Wrap a borrowed (non-owned) pointer by cloning it.
    static Context from_borrowed(const MalboxContext* borrowed) {
        return Context{malbox_context_clone(borrowed)};
    }

    Context(const Context& other) : ptr_(malbox_context_clone(other.ptr_)) {}
    Context& operator=(const Context& other) {
        if (this != &other) {
            if (ptr_) malbox_context_drop(ptr_);
            ptr_ = malbox_context_clone(other.ptr_);
        }
        return *this;
    }
    Context(Context&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    Context& operator=(Context&& other) noexcept {
        if (this != &other) {
            if (ptr_) malbox_context_drop(ptr_);
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }
    ~Context() { if (ptr_) malbox_context_drop(ptr_); }

    /// Access task metadata (id, sample path, config).
    [[nodiscard]] TaskInfo task() const;

    /// Access the result sink for pushing results.
    [[nodiscard]] ResultSink results() const;

    /// Report execution progress (0.0 to 1.0) with a status message.
    void progress(double pct, const char* message) const {
        detail::check_rc(malbox_context_emit_progress(ptr_, pct, message));
    }

    /// Log a warning that will be attached to the task report.
    void warn(const char* message) const {
        detail::check_rc(malbox_context_warn(ptr_, message));
    }

    /// Publish a custom event into the current detonation; every plugin
    /// taking part receives it as an EventTag::Custom event.
    ///
    /// @param kind       Event name, e.g. "window.opened".
    /// @param data_json  Payload as JSON text; nullptr means JSON null.
    void emit(const char* kind, const char* data_json = nullptr) const {
        detail::check_rc(malbox_context_emit(ptr_, kind, data_json));
    }

    /// Add "<plugin>: <text>" to the detonation timeline. Host plugins
    /// only, during a detonation.
    void note(const char* text) const {
        detail::check_rc(malbox_context_note(ptr_, text));
    }

    /// Mark a file path as already collected so auto-collection skips it.
    ///
    /// Call this when your plugin reads a file from the artifacts directory
    /// and sends its own processed version as a result. Without this, the
    /// auto-collector would send the raw file as a duplicate.
    void mark_collected(const char* path) const {
        detail::check_rc(malbox_context_mark_collected(ptr_, path));
    }

    /// Mark a file path as already collected so auto-collection skips it.
    void mark_collected(const std::filesystem::path& path) const {
        mark_collected(path.c_str());
    }

    /// Merge `{key: json_value}` into the task-wide shared data.
    /// `json_value` must be a valid JSON document.
    void shared_put(std::string_view key, std::string_view json_value) const {
        const std::string k{key};
        const std::string v{json_value};
        detail::check_rc(malbox_context_shared_put(ptr_, k.c_str(), v.c_str()));
    }

    /// Skip this artifact's later analysis stages.
    void drop_artifact() const {
        detail::check_rc(malbox_context_drop_artifact(ptr_));
    }

    /// Get the raw opaque pointer (for advanced use).
    [[nodiscard]] const MalboxContext* raw() const noexcept { return ptr_; }

private:
    MalboxContext* ptr_;
};

/// Non-owning view into task metadata stored on the Context.
///
/// Obtained via Context::task(). The TaskInfo borrows the Context's pointer
/// and must not outlive it.
class TaskInfo {
public:
    explicit TaskInfo(MalboxContext* ptr) noexcept : ptr_(ptr) {}

    /// Return the numeric task identifier.
    [[nodiscard]] int32_t id() const {
        int32_t result = malbox_task_get_id(ptr_);
        if (result < 0) {
            const char* msg = nullptr;
            malbox_last_error(&msg);
            throw malbox::Error{ErrorKind::Unknown, msg ? msg : "malbox_task_get_id failed"};
        }
        return result;
    }

    /// Return the path to the sample file as a std::string.
    [[nodiscard]] std::string sample_path() const {
        const char* p = malbox_task_get_sample_path(ptr_);
        if (!p) {
            const char* msg = nullptr;
            malbox_last_error(&msg);
            throw malbox::Error{ErrorKind::Unknown, msg ? msg : "malbox_task_get_sample_path failed"};
        }
        return std::string{p};
    }

    /// Read the sample file into memory and return the bytes.
    [[nodiscard]] std::vector<uint8_t> sample_bytes() const {
        const uint8_t* data  = nullptr;
        uintptr_t      len   = 0;
        int32_t        rc    = malbox_task_get_sample_bytes(ptr_, &data, &len);
        detail::check_rc(rc);
        return std::vector<uint8_t>{data, data + len};
    }

    /// Return all configuration key/value pairs as an unordered_map.
    [[nodiscard]] std::unordered_map<std::string, std::string> config() const {
        uintptr_t count = malbox_task_get_config_count(ptr_);
        std::unordered_map<std::string, std::string> result;
        result.reserve(count);
        for (uintptr_t i = 0; i < count; ++i) {
            const char* key   = nullptr;
            const char* value = nullptr;
            int32_t rc = malbox_task_get_config_entry(ptr_, i, &key, &value);
            detail::check_rc(rc);
            result.emplace(key ? key : "", value ? value : "");
        }
        return result;
    }

    /// Look up a single configuration value by key.
    /// Returns std::nullopt if the key is not present.
    [[nodiscard]] std::optional<std::string> config_value(const char* key) const {
        const char* val = malbox_task_get_config_value(ptr_, key);
        if (!val) {
            return std::nullopt;
        }
        return std::string{val};
    }

    /// Return the resolved plugin parameters as a JSON object string
    /// (`{}` when the task has none).
    [[nodiscard]] std::string params_json() const {
        const char* p = malbox_task_get_params_json(ptr_);
        if (!p) {
            const char* msg = nullptr;
            malbox_last_error(&msg);
            throw malbox::Error{ErrorKind::Unknown, msg ? msg : "malbox_task_get_params_json failed"};
        }
        return std::string{p};
    }

    /// Return the task's reports from the stages before `final` as a JSON
    /// array of report entries; final-stage plugins only.
    [[nodiscard]] std::string report_index_json() const {
        const char* p = malbox_task_get_report_index_json(ptr_);
        if (!p) {
            const char* msg = nullptr;
            malbox_last_error(&msg);
            throw malbox::Error{ErrorKind::Unknown, msg ? msg : "malbox_task_get_report_index_json failed"};
        }
        return std::string{p};
    }

    /// Return the full report `id` from report_index_json() as a JSON
    /// object string; final-stage plugins only.
    [[nodiscard]] std::string report_json(int32_t id) const {
        const char* p = malbox_task_get_report_json(ptr_, id);
        if (!p) {
            const char* msg = nullptr;
            malbox_last_error(&msg);
            throw malbox::Error{ErrorKind::Unknown, msg ? msg : "malbox_task_get_report_json failed"};
        }
        return std::string{p};
    }

#ifdef MALBOX_HAS_NLOHMANN_JSON
    /// Return the resolved plugin parameters as a JSON object.
    [[nodiscard]] nlohmann::json params() const {
        return nlohmann::json::parse(params_json());
    }

    /// Return the task's reports from the stages before `final`.
    [[nodiscard]] nlohmann::json report_index() const {
        return nlohmann::json::parse(report_index_json());
    }

    /// Return the full report `id` from report_index().
    [[nodiscard]] nlohmann::json report(int32_t id) const {
        return nlohmann::json::parse(report_json(id));
    }
#endif

private:
    MalboxContext* ptr_;  // non-owning, borrows from Context
};

/// Non-owning handle for pushing results via the Context.
///
/// Obtained via Context::results(). The ResultSink borrows the Context's
/// pointer and must not outlive it.
class ResultSink {
public:
    explicit ResultSink(MalboxContext* ptr) noexcept : ptr_(ptr) {}

    /// Push a single PluginResult to the daemon.
    void push(const PluginResult& result) const {
        flush(std::span<const PluginResult>(&result, 1));
    }

    /// Push a diagnostic log of the current job. Logs are stored with the
    /// job, never as artifacts.
    void push_log(const PluginResult& r) const {
        switch (r.tag()) {
            case PluginResult::Tag::Json:
                detail::check_rc(malbox_context_push_log(
                    ptr_, r.name().c_str(), r.data().data(), r.data().size(), 1));
                break;
            case PluginResult::Tag::Bytes:
                detail::check_rc(malbox_context_push_log(
                    ptr_, r.name().c_str(), r.data().data(), r.data().size(), 2));
                break;
            case PluginResult::Tag::File:
                detail::check_rc(malbox_context_push_log(
                    ptr_, r.name().c_str(),
                    reinterpret_cast<const uint8_t*>(r.path().c_str()),
                    r.path().size() + 1, 3));
                break;
        }
    }

    /// Push a JSON-encoded result from raw bytes.
    void push_json(const char* name, std::span<const uint8_t> data) const {
        const char* names[] = {name};
        const uint8_t* datas[] = {data.data()};
        uintptr_t lens[] = {data.size()};
        int32_t formats[] = {1};
        detail::check_rc(malbox_context_flush_results(ptr_, names, datas, lens, formats, 1));
    }

    /// Push a raw-bytes result.
    void push_bytes(const char* name, std::span<const uint8_t> data) const {
        const char* names[] = {name};
        const uint8_t* datas[] = {data.data()};
        uintptr_t lens[] = {data.size()};
        int32_t formats[] = {2};
        detail::check_rc(malbox_context_flush_results(ptr_, names, datas, lens, formats, 1));
    }

    /// Push a file-reference result. The file at path will be read by the runtime.
    void push_file(const char* name, const char* path) const {
        const char* names[] = {name};
        const uint8_t* datas[] = {reinterpret_cast<const uint8_t*>(path)};
        uintptr_t lens[] = {std::strlen(path) + 1};
        int32_t formats[] = {3};
        detail::check_rc(malbox_context_flush_results(ptr_, names, datas, lens, formats, 1));
    }

    /// Push a child artifact from in-memory bytes.
    void push_artifact(std::string_view name, std::span<const uint8_t> data, ArtifactOpts opts = {}) const {
        const std::string n{name};
        detail::check_rc(malbox_context_push_artifact(
            ptr_, n.c_str(), data.data(), data.size(), 1,
            static_cast<int32_t>(opts.relation), opts.analyze,
            opts.allow_dynamic_recursion ? 1 : 0));
    }

    /// Push a child artifact from a file on disk.
    void push_artifact_file(std::string_view name, const std::filesystem::path& path, ArtifactOpts opts = {}) const {
        const std::string n{name};
        const std::string p = path.string();
        detail::check_rc(malbox_context_push_artifact(
            ptr_, n.c_str(), reinterpret_cast<const uint8_t*>(p.data()), p.size(), 2,
            static_cast<int32_t>(opts.relation), opts.analyze,
            opts.allow_dynamic_recursion ? 1 : 0));
    }

    /// Flush a batch of PluginResult objects to the daemon.
    void flush(std::span<const PluginResult> results) const {
        if (results.empty()) return;

        std::vector<const char*> names;
        std::vector<const uint8_t*> datas;
        std::vector<uintptr_t> data_lens;
        std::vector<int32_t> formats;

        names.reserve(results.size());
        datas.reserve(results.size());
        data_lens.reserve(results.size());
        formats.reserve(results.size());

        for (const auto& r : results) {
            switch (r.tag()) {
                case PluginResult::Tag::Json:
                    names.push_back(r.name().c_str());
                    datas.push_back(r.data().data());
                    data_lens.push_back(r.data().size());
                    formats.push_back(1);
                    break;
                case PluginResult::Tag::Bytes:
                    names.push_back(r.name().c_str());
                    datas.push_back(r.data().data());
                    data_lens.push_back(r.data().size());
                    formats.push_back(2);
                    break;
                case PluginResult::Tag::File:
                    names.push_back(r.name().c_str());
                    datas.push_back(reinterpret_cast<const uint8_t*>(r.path().c_str()));
                    data_lens.push_back(r.path().size() + 1);
                    formats.push_back(3);
                    break;
            }
        }

        if (names.empty()) return;

        detail::check_rc(malbox_context_flush_results(
            ptr_, names.data(), datas.data(), data_lens.data(),
            formats.data(), names.size()));
    }

#ifdef MALBOX_HAS_NLOHMANN_JSON
    /// Push a JSON result by serialising an nlohmann::json-compatible type T.
    template <typename T>
    void push_json(const char* name, const T& value) const {
        std::string s = nlohmann::json(value).dump();
        push_json(name, std::span<const uint8_t>{
            reinterpret_cast<const uint8_t*>(s.data()), s.size()});
    }
#endif

private:
    MalboxContext* ptr_;  // non-owning
};

// Inline definitions after both classes are complete
inline TaskInfo Context::task() const { return TaskInfo{ptr_}; }
inline ResultSink Context::results() const { return ResultSink{ptr_}; }

} // namespace malbox
