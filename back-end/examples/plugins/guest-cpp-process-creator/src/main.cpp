// A guest plugin that creates the sample process itself.
//
// The SDK turns the daemon's launch spec into a PreparedLaunch (resolved
// program, argv, complete environment, absolute cwd, suspension request);
// this plugin decides only *how* the process is created. On POSIX guests it
// forks, stops the child right before execve when a suspended start was
// requested, and continues it with SIGCONT in resume_process. Elsewhere it
// hands creation back to the SDK's stock creator.
//
// It also reaps the child to learn its exact exit status, publishes custom
// events other plugins in the detonation can react to, and pushes a
// "launch" result when the detonation stops.

#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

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

std::span<const uint8_t> as_bytes(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

/// How the sample process ended, as the parent saw it through waitpid.
struct Termination {
    std::optional<int> exit_code;  // normal exit
    std::optional<int> signal;     // killed by a signal

    void append_json(std::string& out) const {
        out += R"("exit_code":)";
        out += exit_code ? std::to_string(*exit_code) : "null";
        out += R"(,"signal":)";
        out += signal ? std::to_string(*signal) : "null";
    }
};

/// What this plugin knows about the current detonation's sample. Shared with
/// the reaper thread, hence the mutex and the shared_ptr.
struct LaunchState {
    std::mutex                 mu;
    std::string                program;
    std::vector<std::string>   argv;
    std::optional<uint32_t>    pid;
    bool                       created_suspended = false;
    bool                       resumed = false;
    std::optional<Termination> termination;
};

#ifndef _WIN32

/// File descriptor closed on scope exit.
class Fd {
public:
    explicit Fd(int fd = -1) noexcept : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { reset(); }
    [[nodiscard]] int get() const noexcept { return fd_; }
    void reset() noexcept {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_;
};

[[noreturn]] void throw_errno(const std::string& what, int err) {
    throw malbox::Error{malbox::ErrorKind::Unknown, what + ": " + std::strerror(err)};
}

/// In the forked child: report errno through `err_fd` and exit with `code`.
[[noreturn]] void child_fail(int err_fd, int code) {
    const int err = errno;
    ssize_t n;
    do { n = ::write(err_fd, &err, sizeof err); } while (n < 0 && errno == EINTR);
    ::_exit(code);
}

/// Runs in the forked child: only async-signal-safe calls from here on.
[[noreturn]] void exec_child(const char* program, char* const* argv, char* const* envp,
                             const char* cwd, int null_fd, int err_fd, bool stop_first) {
    // Own session: the sample does not share our process group or terminal.
    ::setsid();
    if (::chdir(cwd) != 0) child_fail(err_fd, 126);
    for (int fd = 0; fd <= 2; ++fd) ::dup2(null_fd, fd);

    // Do not leak the plugin's signal setup into the sample.
    ::signal(SIGPIPE, SIG_DFL);
    sigset_t none;
    ::sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, nullptr);

    // Suspended start: stop before execve so nothing of the sample has run
    // when the other plugins see SampleCreated. resume_process sends SIGCONT.
    if (stop_first) ::raise(SIGSTOP);

    ::execve(program, argv, envp);
    child_fail(err_fd, 127);
}

/// fork/exec the prepared launch; returns the child's pid.
pid_t spawn(const malbox::PreparedLaunch& launch) {
    // Everything the child touches is built before fork(): allocating after
    // fork in a multithreaded process is not safe.
    std::vector<char*> argv;
    argv.reserve(launch.argv.size() + 1);
    for (const auto& a : launch.argv) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    std::vector<std::string> env_strings;
    env_strings.reserve(launch.env.size());
    for (const auto& [key, value] : launch.env) env_strings.push_back(key + "=" + value);
    std::vector<char*> envp;
    envp.reserve(env_strings.size() + 1);
    for (const auto& e : env_strings) envp.push_back(const_cast<char*>(e.c_str()));
    envp.push_back(nullptr);

    // A stopped child cannot report an execve failure until it is resumed,
    // so catch the common case up front.
    if (::access(launch.program.c_str(), X_OK) != 0) {
        throw_errno("cannot execute " + launch.program, errno);
    }

    Fd null_fd{::open("/dev/null", O_RDWR | O_CLOEXEC)};
    if (null_fd.get() < 0) throw_errno("open /dev/null", errno);

    // Close-on-exec pipe: EOF means execve succeeded, an int is the errno of
    // the step that failed.
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) throw_errno("pipe2", errno);
    Fd err_read{fds[0]};
    Fd err_write{fds[1]};

    const pid_t pid = ::fork();
    if (pid < 0) throw_errno("fork", errno);
    if (pid == 0) {
        exec_child(launch.program.c_str(), argv.data(), envp.data(), launch.cwd.c_str(),
                   null_fd.get(), err_write.get(), launch.suspended);
    }
    err_write.reset();

    auto child_error = [&]() -> std::optional<int> {
        int err = 0;
        ssize_t n;
        do { n = ::read(err_read.get(), &err, sizeof err); } while (n < 0 && errno == EINTR);
        return n == static_cast<ssize_t>(sizeof err) ? std::optional<int>{err} : std::nullopt;
    };

    if (launch.suspended) {
        // Wait until the child has stopped itself (or died trying to get there).
        int status = 0;
        pid_t r;
        do { r = ::waitpid(pid, &status, WUNTRACED); } while (r < 0 && errno == EINTR);
        if (r < 0) throw_errno("waitpid", errno);
        if (!WIFSTOPPED(status)) {
            const auto err = child_error();
            throw_errno("cannot start " + launch.program, err.value_or(ECHILD));
        }
    } else if (const auto err = child_error()) {
        ::waitpid(pid, nullptr, 0);
        throw_errno("cannot start " + launch.program, *err);
    }
    return pid;
}

/// Reap the child on a background thread: record how it ended and publish
/// it to the detonation. `ctx` is a copy, so it outlives create_process.
void reap(std::shared_ptr<LaunchState> state, malbox::Context ctx, pid_t pid) {
    std::thread([state = std::move(state), ctx = std::move(ctx), pid] {
        int status = 0;
        pid_t r;
        do { r = ::waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);
        if (r < 0) return;

        Termination t;
        if (WIFEXITED(status)) t.exit_code = WEXITSTATUS(status);
        if (WIFSIGNALED(status)) t.signal = WTERMSIG(status);
        {
            std::lock_guard lock{state->mu};
            state->termination = t;
        }

        std::string data = R"({"pid":)" + std::to_string(pid) + ",";
        t.append_json(data);
        data += "}";
        try {
            ctx.emit("process-creator.exited", data.c_str());
        } catch (const malbox::Error& e) {
            // The detonation already ended (e.g. the sample outlived the
            // timeout and was killed); there is nobody left to tell.
            std::printf("[guest-cpp-process-creator] exit of %d not published: %s\n",
                        static_cast<int>(pid), e.what());
        }
    }).detach();
}

#endif  // !_WIN32

class ProcessCreatorPlugin final : public malbox::GuestPlugin, public malbox::CreateProcess {
public:
    std::optional<malbox::LaunchOutcome> create_process(
        const malbox::Context& ctx, const malbox::PreparedLaunch& launch) override {
#ifdef _WIN32
        // Not implemented for Windows guests: let the SDK's stock creator
        // (CreateProcessW with launch.command_line) do it.
        (void)ctx;
        (void)launch;
        return std::nullopt;
#else
        const pid_t pid = spawn(launch);
        const auto upid = static_cast<uint32_t>(pid);
        {
            std::lock_guard lock{state_->mu};
            state_->program           = launch.program;
            state_->argv              = launch.argv;
            state_->pid               = upid;
            state_->created_suspended = launch.suspended;
        }
        reap(state_, ctx, pid);

        // Tell every plugin in the detonation (host plugins included) how
        // the sample was started.
        std::string data = R"({"pid":)" + std::to_string(upid) + R"(,"program":)";
        append_json_string(data, launch.program);
        data += R"(,"suspended":)";
        data += launch.suspended ? "true" : "false";
        data += "}";
        ctx.emit("process-creator.spawned", data.c_str());

        // Report the actual state: the daemon resumes a suspended process
        // through resume_process once every plugin handled SampleCreated.
        return malbox::LaunchOutcome{upid, launch.suspended};
#endif
    }

    bool resume_process(const malbox::Context& ctx, uint32_t pid) override {
        (void)ctx;
#ifdef _WIN32
        (void)pid;
        return false;
#else
        if (::kill(static_cast<pid_t>(pid), SIGCONT) != 0) {
            throw_errno("resume " + std::to_string(pid), errno);
        }
        std::lock_guard lock{state_->mu};
        state_->resumed = true;
        return true;
#endif
    }

    void on_event(const malbox::Context& ctx, const malbox::Event& event) override {
        switch (event.tag()) {
        case malbox::EventTag::DetonationStarted:
            // The plugin is ephemeral, but start fresh anyway so a reused
            // process never reports the previous detonation's sample. A
            // reaper still running for that sample keeps its own state.
            state_ = std::make_shared<LaunchState>();
            break;
        case malbox::EventTag::SampleCreated: {
            const auto sample = event.sample();
            // With sample.suspended the process has not run yet: this is
            // where a monitor would attach before it is resumed.
            std::printf("[guest-cpp-process-creator] sample %s is pid %u%s\n",
                        sample.image.c_str(), sample.pid,
                        sample.suspended ? " (suspended)" : "");
            break;
        }
        case malbox::EventTag::ProcessExited:
            std::printf("[guest-cpp-process-creator] pid %u exited\n", event.pid());
            break;
        case malbox::EventTag::Custom:
            // Our own events come back too; only log what others publish.
            if (event.custom_source() != malbox::generated::plugin_meta.name) {
                std::printf("[guest-cpp-process-creator] %s from %s: %s\n",
                            event.custom_kind().c_str(), event.custom_source().c_str(),
                            event.custom_data_json().c_str());
            }
            break;
        case malbox::EventTag::DetonationStopped:
            push_launch_result(ctx, event.stop_reason());
            break;
        default:
            break;
        }
    }

private:
    void push_launch_result(const malbox::Context& ctx, const std::string& stop_reason) {
        std::string json = "{";
        {
            std::lock_guard lock{state_->mu};
            if (!state_->pid) return;  // another plugin created the process
            json += R"("program":)";
            append_json_string(json, state_->program);
            json += R"(,"argv":[)";
            for (std::size_t i = 0; i < state_->argv.size(); ++i) {
                if (i) json += ',';
                append_json_string(json, state_->argv[i]);
            }
            json += R"(],"pid":)" + std::to_string(*state_->pid);
            json += R"(,"created_suspended":)";
            json += state_->created_suspended ? "true" : "false";
            json += R"(,"resumed":)";
            json += state_->resumed ? "true" : "false";
            json += R"(,"exited":)";
            json += state_->termination ? "true," : "false,";
            state_->termination.value_or(Termination{}).append_json(json);
        }
        json += R"(,"stop_reason":)";
        append_json_string(json, stop_reason);
        json += "}";
        ctx.results().push(malbox::PluginResult::json("launch", as_bytes(json)));
    }

    std::shared_ptr<LaunchState> state_ = std::make_shared<LaunchState>();
};

}  // namespace

int main() {
    // plugin_meta and runtime_config are generated from plugin.toml.
    malbox::run_guest_plugin(
        std::make_unique<ProcessCreatorPlugin>(),
        malbox::generated::plugin_meta,
        malbox::generated::runtime_config);
    return 0;
}
