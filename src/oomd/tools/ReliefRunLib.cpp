/*
 * Copyright (C) 2018-present, Facebook, Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include "oomd/tools/ReliefRunLib.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <json/reader.h>
#include <json/value.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <memory>
#include <set>
#include <thread>
#include <tuple>
#include <sstream>

#include "oomd/util/Util.h"

namespace Oomd {
namespace ReliefRun {

std::optional<std::string> unifiedCgroupPath(
    const std::string& procSelfCgroup) {
  for (const auto& line : Util::split(procSelfCgroup, '\n')) {
    if (line.starts_with("0::/")) {
      return line.substr(3);
    }
  }
  return std::nullopt;
}

std::string leafName(const std::string& path) {
  const auto slash = path.rfind('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::optional<std::string> reliefServiceRefusal(
    const std::string& cgroupPath,
    const std::string& unit) {
  const std::string expected = std::string("/") + kReliefSlice + "/" + unit;
  if (!unit.ends_with(".service") || unit.find('/') != std::string::npos) {
    return "unit " + unit + " is not a service name";
  }
  if (cgroupPath != expected) {
    return "cgroup " + cgroupPath + " is not " + expected;
  }
  return std::nullopt;
}

std::string unitName(const std::string& command, const std::string& suffix) {
  std::string clean;
  for (char c : leafName(command)) {
    clean += std::isalnum(static_cast<unsigned char>(c)) || c == '-' ||
            c == '_' || c == '.'
        ? c
        : '_';
  }
  if (clean.empty()) {
    clean = "job";
  }
  if (clean.size() > 64) {
    clean.resize(64);
  }
  return "relief-" + clean + "-" + suffix + ".service";
}

bool isLauncherOwnerRef(const std::string& owner) {
  if (owner.empty() || owner.size() > 200) {
    return false;
  }
  for (char c : owner) {
    if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' ||
          c == ':' || c == '/' || c == '@' || c == '+' || c == '-')) {
      return false;
    }
  }
  return true;
}

bool isPassedEnvName(const std::string& name) {
  static const std::vector<std::string> kNames = {
      "PATH", "TERM", "COLORTERM", "NO_COLOR", "LANG", "LANGUAGE", "TZ"};
  for (const auto& n : kNames) {
    if (name == n) {
      return true;
    }
  }
  if (!name.starts_with("LC_") || name.size() == 3) {
    return false;
  }
  for (char c : name.substr(3)) {
    if (!(std::isupper(static_cast<unsigned char>(c)) || c == '_')) {
      return false;
    }
  }
  return true;
}

std::optional<std::string> cwdRefusal(
    const std::string& cwd,
    const std::string& home) {
  if (!cwd.starts_with("/")) {
    return "working directory " + cwd + " is not absolute";
  }
  for (char c : cwd) {
    if (std::isspace(static_cast<unsigned char>(c)) || c == '"' || c == '\'' ||
        c == '\\' || c == '%' || c == '$') {
      return "working directory " + cwd +
          " has whitespace, quoting, % or $ characters";
    }
  }
  if (cwd == "/") {
    return std::string("the job may not write the whole file system");
  }
  if (home == cwd || home.starts_with(cwd + "/")) {
    return "working directory " + cwd + " contains the home directory " + home +
        "; start the job from a project directory";
  }
  return std::nullopt;
}

std::vector<std::string> containmentProperties(const std::string& cwd) {
  return {
      // Never restarted: a killed job is not resubmitted
      "Restart=no",
      // No sudo or other setuid escalation out of the sandbox
      "NoNewPrivileges=yes",
      "RestrictSUIDSGID=yes",
      // socket() may create only the kernel crypto API family (a transient
      // unit cannot take an empty list), so no socket that reaches another
      // process: no user or system bus (so no StartTransientUnit), no broker
      // on a Unix or loopback socket. That filter covers socket() only:
      // io_uring, which can create and connect sockets without socket(), is
      // refused below; socketpair() makes only a connected pair inside the
      // job; and the job inherits no descriptor of the caller (see
      // startArgv). Other process ABIs are refused, so no compat socketcall
      // or other unfiltered entry point remains.
      "RestrictAddressFamilies=AF_ALG",
      "SystemCallArchitectures=native",
      "SystemCallFilter=~@debug @mount @module @raw-io @reboot @swap "
      "@cpu-emulation @obsolete io_uring_setup io_uring_enter "
      "io_uring_register pidfd_getfd",
      "SystemCallErrorNumber=EPERM",
      "PrivateNetwork=yes",
      "PrivateIPC=yes",
      "RestrictNamespaces=yes",
      "LockPersonality=yes",
      "RestrictRealtime=yes",
      // Its own PID namespace and only its own processes in /proc: no
      // outside process to signal, trace or open. The launcher's --init is
      // PID 1 there (see startArgv).
      "PrivatePIDs=yes",
      "ProtectProc=invisible",
      "ProcSubset=pid",
      // Writes only to its working directory and a private /tmp and
      // /var/tmp, so it cannot drop work into another program's spool.
      // ProtectSystem=strict leaves /dev, /proc and /sys writable: only the
      // standard pseudo devices and terminals (the host /dev, so the
      // terminal systemd-run forwards is the job's), no shared memory or
      // queues, read-only kernel tunables, and no module, log, clock or
      // hostname control.
      "ProtectSystem=strict",
      "ProtectHome=read-only",
      "ProtectControlGroups=yes",
      "PrivateTmp=yes",
      "DevicePolicy=closed",
      "DeviceAllow=char-pts rw",
      "DeviceAllow=/dev/tty rw",
      "InaccessiblePaths=-/dev/shm -/dev/mqueue -/dev/hugepages",
      "ProtectKernelTunables=yes",
      "ProtectKernelModules=yes",
      "ProtectKernelLogs=yes",
      "ProtectClock=yes",
      "ProtectHostname=yes",
      "ReadWritePaths=" + cwd,
  };
}

std::vector<std::string> startArgv(const StartRequest& request) {
  std::vector<std::string> argv{
      "systemd-run",
      "--quiet",
      "--collect",
      "--wait",
      request.tty ? "--pty" : "--pipe",
      "--expand-environment=no",
      "--unit=" + request.unit,
      std::string("--slice=") + kReliefSlice,
      "--uid=" + std::to_string(request.uid),
      "--gid=" + std::to_string(request.gid),
      "--working-directory=" + request.cwd,
      // Runs first, as root inside the unit's own cgroup, and admits it; on
      // failure ("-") the job still runs, unadmitted.
      "--property=ExecStartPre=-+" + request.self + " --admit " + request.unit +
          " --owner " + request.owner + " --uid " + std::to_string(request.uid),
  };
  for (const auto& p : containmentProperties(request.cwd)) {
    argv.push_back("--property=" + p);
  }
  for (const auto& e : request.env) {
    argv.push_back("--setenv=" + e);
  }
  argv.push_back("--");
  // The launcher's minimal PID 1 for the job's PID namespace: it starts the
  // job as its child, so the job receives stop and terminal signals as
  // usual, and exits with the job's status.
  argv.push_back(request.self);
  argv.push_back("--init");
  argv.push_back("--");
  argv.insert(argv.end(), request.job.begin(), request.job.end());
  return argv;
}

namespace {

std::optional<Json::Value> parseStrictJson(const std::string& text) {
  Json::CharReaderBuilder builder;
  Json::CharReaderBuilder::strictMode(&builder.settings_);
  builder["rejectDupKeys"] = true;
  builder["failIfExtra"] = true;
  std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
  Json::Value root;
  std::string errors;
  if (!reader->parse(text.data(), text.data() + text.size(), &root, &errors)) {
    return std::nullopt;
  }
  return root;
}

bool hasExactlyKeys(const Json::Value& obj, std::set<std::string> keys) {
  if (!obj.isObject()) {
    return false;
  }
  const auto members = obj.getMemberNames();
  return std::set<std::string>(members.begin(), members.end()) == keys;
}

std::optional<std::vector<std::string>> stringArray(const Json::Value& v) {
  if (!v.isArray()) {
    return std::nullopt;
  }
  std::vector<std::string> out;
  for (const auto& e : v) {
    if (!e.isString()) {
      return std::nullopt;
    }
    out.push_back(e.asString());
  }
  return out;
}

// Programs that run whatever they are given: never a producer profile.
bool isGenericExecutor(const std::string& path) {
  static const std::set<std::string> kExecutors{
      "sh",      "bash",   "dash",     "zsh",     "fish",   "env",
      "perl",    "ruby",   "node",     "nix",     "nix-shell",
      "busybox", "coreutils", "sudo",  "doas",    "su",     "runuser",
      "systemd-run", "xargs", "find",  "timeout", "nice",   "ionice",
      "stdbuf",  "setsid", "nohup",    "chroot",  "unshare", "nsenter",
      "make",    "cargo",  "oomd-relief-run"};
  const auto base = leafName(path);
  return kExecutors.contains(base) || base.starts_with("python") ||
      base.starts_with("lua") || base.starts_with("php");
}

} // namespace

std::optional<std::string> policyIdOfStorePath(const std::string& realPath) {
  static const std::string kStore = "/nix/store/";
  if (!realPath.starts_with(kStore)) {
    return std::nullopt;
  }
  const std::string rest = realPath.substr(kStore.size());
  if (rest.size() < 34 || rest[32] != '-' ||
      rest.find('/') != std::string::npos) {
    return std::nullopt;
  }
  const std::string id = rest.substr(0, 32);
  if (!BoundKill::isPolicyId(id)) {
    return std::nullopt;
  }
  return id;
}

std::variant<std::string, std::vector<Profile>> parsePolicy(
    const std::string& json) {
  const auto root = parseStrictJson(json);
  if (!root) {
    return std::string("not strict JSON");
  }
  if (!hasExactlyKeys(*root, {"version", "profiles"})) {
    return std::string("needs exactly the keys version and profiles");
  }
  const auto& version = (*root)["version"];
  if (!version.isInt() || version.asInt() != 1) {
    return std::string("unsupported version");
  }
  const auto& list = (*root)["profiles"];
  if (!list.isArray()) {
    return std::string("profiles is not a list");
  }
  std::vector<Profile> profiles;
  std::set<std::string> names;
  std::set<std::tuple<std::string, std::vector<std::string>, std::string>>
      commands;
  for (const auto& entry : list) {
    if (!hasExactlyKeys(entry, {"name", "class", "path", "argv", "cwd"}) ||
        !entry["name"].isString() || !entry["class"].isString() ||
        !entry["path"].isString() || !entry["cwd"].isString()) {
      return std::string(
          "a profile needs exactly name, class, path, argv and cwd");
    }
    Profile profile{
        .name = entry["name"].asString(),
        .path = entry["path"].asString(),
        .cwd = entry["cwd"].asString()};
    if (!BoundKill::isProfileName(profile.name) ||
        !names.insert(profile.name).second) {
      return "invalid or repeated profile name '" + profile.name + "'";
    }
    auto workClass = BoundKill::parseWorkClass(entry["class"].asString());
    if (!workClass) {
      return "profile " + profile.name + ": unknown class";
    }
    profile.workClass = *workClass;
    if (!profile.path.starts_with("/nix/store/") ||
        profile.path.find("/../") != std::string::npos ||
        profile.path.find("/./") != std::string::npos ||
        profile.path.find("//") != std::string::npos ||
        profile.path.ends_with("/")) {
      return "profile " + profile.name + ": path is not a store path";
    }
    if (isGenericExecutor(profile.path)) {
      return "profile " + profile.name +
          ": a generic interpreter or executor is never a profile";
    }
    auto argv = stringArray(entry["argv"]);
    if (!argv || argv->empty() || (*argv)[0].empty()) {
      return "profile " + profile.name + ": argv must be a non-empty list";
    }
    profile.argv = std::move(*argv);
    if (profile.argv[0] != profile.path) {
      return "profile " + profile.name + ": argv[0] must be the path";
    }
    if (profile.cwd.find("/../") != std::string::npos ||
        profile.cwd.ends_with("/..") || profile.cwd.find("/./") != std::string::npos ||
        profile.cwd.find("//") != std::string::npos ||
        (profile.cwd.size() > 1 && profile.cwd.ends_with("/")) ||
        cwdRefusal(profile.cwd, "/nonexistent-home")) {
      return "profile " + profile.name +
          ": cwd must be a plain absolute directory other than /";
    }
    if (!commands.emplace(profile.path, profile.argv, profile.cwd).second) {
      return "profile " + profile.name +
          " repeats another profile's command and directory";
    }
    profiles.push_back(std::move(profile));
  }
  return profiles;
}

std::variant<std::string, ExecCommand> parseExecStart(const std::string& json) {
  const auto root = parseStrictJson(json);
  if (!root || !hasExactlyKeys(*root, {"type", "data"})) {
    return std::string("not a busctl property reply");
  }
  if (!(*root)["type"].isString() ||
      (*root)["type"].asString() != "a(sasbttttuii)") {
    return std::string("ExecStart has an unexpected type");
  }
  const auto& data = (*root)["data"];
  if (!data.isArray() || data.size() != 1) {
    return std::string("the unit does not have exactly one ExecStart command");
  }
  const auto& entry = data[0];
  if (!entry.isArray() || entry.size() != 10 || !entry[0].isString()) {
    return std::string("malformed ExecStart entry");
  }
  auto argv = stringArray(entry[1]);
  if (!argv || argv->empty()) {
    return std::string("malformed ExecStart argv");
  }
  ExecCommand command{.path = entry[0].asString(), .argv = std::move(*argv)};
  if (!command.path.starts_with("/")) {
    return std::string("ExecStart path is not absolute");
  }
  return command;
}

std::optional<std::string> parseStringProperty(const std::string& json) {
  const auto root = parseStrictJson(json);
  if (!root || !hasExactlyKeys(*root, {"type", "data"}) ||
      !(*root)["type"].isString() || (*root)["type"].asString() != "s" ||
      !(*root)["data"].isString()) {
    return std::nullopt;
  }
  return (*root)["data"].asString();
}

std::string unitObjectPath(const std::string& unit) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out = "/org/freedesktop/systemd1/unit/";
  for (size_t i = 0; i < unit.size(); ++i) {
    const auto c = static_cast<unsigned char>(unit[i]);
    if (std::isalnum(c) && !(i == 0 && std::isdigit(c))) {
      out += static_cast<char>(c);
    } else {
      out += '_';
      out += kHex[c >> 4];
      out += kHex[c & 0xf];
    }
  }
  return out;
}

std::optional<std::vector<std::string>> jobOfExecStart(
    const ExecCommand& command,
    const std::string& self) {
  const auto& a = command.argv;
  if (command.path != self || a.size() < 4 || a[0] != self ||
      a[1] != "--init" || a[2] != "--") {
    return std::nullopt;
  }
  return std::vector<std::string>(a.begin() + 3, a.end());
}

const Profile* matchProfile(
    const std::vector<Profile>& profiles,
    const std::vector<std::string>& job,
    const std::string& cwd) {
  if (job.empty()) {
    return nullptr;
  }
  for (const auto& profile : profiles) {
    if (profile.path == job[0] && profile.argv == job &&
        profile.cwd == cwd) {
      return &profile;
    }
  }
  return nullptr;
}

namespace {

enum class Wait { Ready, Woken, Failed };

// Waits until @param fd is ready for @param events, or @param wake (if >= 0)
// is readable.
Wait await(int fd, short events, int wake) {
  for (;;) {
    std::array<struct ::pollfd, 2> fds{};
    fds[0] = {.fd = fd, .events = events, .revents = 0};
    fds[1] = {.fd = wake, .events = POLLIN, .revents = 0};
    if (::poll(fds.data(), wake >= 0 ? 2 : 1, -1) < 0) {
      if (errno == EINTR) {
        continue;
      }
      return Wait::Failed;
    }
    if (wake >= 0 && fds[1].revents != 0) {
      return Wait::Woken;
    }
    if (fds[0].revents != 0) {
      return Wait::Ready;
    }
  }
}

// One end of a copy, named for diagnostics
struct End {
  int fd;
  const char* name;
};

/*
 * Copies @param from to @param to. One of them is a pipe of ours (blocking);
 * the other is the caller's descriptor, @param caller, which may be
 * non-blocking: it is awaited for @param callerEvents. With @param wake >= 0,
 * waiting for the caller also ends when wake becomes readable.
 *
 * Returns nullopt when the copy ended normally (the source ended, the copy
 * was told to stop, or the sink's reader went away), or what failed.
 *
 * Plain read and write, not splice(2): write(2) holds the file's position
 * lock, so the copies of stdout and stderr into one shared file description
 * (">file 2>&1") append in turn; splice without an offset does not, and two
 * copies would write at the same offset over each other.
 */
std::optional<std::string> copyStream(
    End from,
    End to,
    int caller,
    short callerEvents,
    int wake) {
  const auto failed = [](const char* doing, const char* name) {
    return std::string(doing) + " " + name + ": " + std::strerror(errno);
  };
  const bool callerIsSource = caller == from.fd;
  std::array<char, 65536> buf{};
  for (;;) {
    // Wait for input before taking any: the input copy never blocks on the
    // caller while it could be told to stop.
    if (callerIsSource) {
      switch (await(caller, callerEvents, wake)) {
        case Wait::Ready:
          break;
        case Wait::Woken:
          return std::nullopt;
        case Wait::Failed:
          return failed("waiting for", from.name);
      }
    }
    const ssize_t n = ::read(from.fd, buf.data(), buf.size());
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
      continue;
    }
    if (n < 0) {
      return failed("reading", from.name);
    }
    if (n == 0) {
      return std::nullopt;
    }
    for (ssize_t done = 0; done < n;) {
      const ssize_t w = ::write(to.fd, buf.data() + done, n - done);
      if (w > 0) {
        done += w;
        continue;
      }
      if (w < 0 && errno == EINTR) {
        continue;
      }
      if (w < 0 && errno == EAGAIN && !callerIsSource) {
        if (await(caller, callerEvents, -1) != Wait::Ready) {
          return failed("waiting to write", to.name);
        }
        continue;
      }
      if (w < 0 && errno == EPIPE) {
        // The reader went away: the caller closed its end, or the job stopped
        // reading its input. As on a direct pipe, this is not a failure.
        return std::nullopt;
      }
      if (w == 0) {
        errno = EIO;
      }
      return failed("writing", to.name);
    }
  }
}

} // namespace

std::variant<std::string, RelayOutcome> relay(
    const std::vector<std::string>& args,
    CallerStreams caller) {
  if (args.empty()) {
    return std::string("nothing to run");
  }
  int in[2], out[2], err[2], wake[2];
  if (::pipe2(in, O_CLOEXEC) != 0 || ::pipe2(out, O_CLOEXEC) != 0 ||
      ::pipe2(err, O_CLOEXEC) != 0 || ::pipe2(wake, O_CLOEXEC) != 0) {
    return std::string("cannot create pipes: ") + std::strerror(errno);
  }
  std::vector<char*> argv;
  for (const auto& a : args) {
    argv.push_back(const_cast<char*>(a.c_str()));
  }
  argv.push_back(nullptr);
  const pid_t pid = ::fork();
  if (pid < 0) {
    return std::string("cannot fork: ") + std::strerror(errno);
  }
  if (pid == 0) {
    if (::dup2(in[0], STDIN_FILENO) < 0 || ::dup2(out[1], STDOUT_FILENO) < 0 ||
        ::dup2(err[1], STDERR_FILENO) < 0) {
      ::_exit(127);
    }
    ::execvp(argv[0], argv.data());
    ::_exit(127);
  }
  ::close(in[0]);
  ::close(out[1]);
  ::close(err[1]);
  // A gone reader is an error return from write, not a signal.
  ::signal(SIGPIPE, SIG_IGN);

  std::optional<std::string> inputFailure, outputFailure, errorsFailure;
  std::thread input([&] {
    inputFailure = copyStream(
        {caller.in, "the caller's stdin"},
        {in[1], "the job's stdin"},
        caller.in,
        POLLIN,
        wake[0]);
    ::close(in[1]);
  });
  std::thread output([&] {
    outputFailure = copyStream(
        {out[0], "the job's stdout"},
        {caller.out, "stdout"},
        caller.out,
        POLLOUT,
        -1);
    // On failure the job sees a broken pipe if it writes again.
    ::close(out[0]);
  });
  std::thread errors([&] {
    errorsFailure = copyStream(
        {err[0], "the job's stderr"},
        {caller.err, "stderr"},
        caller.err,
        POLLOUT,
        -1);
    ::close(err[0]);
  });
  output.join();
  errors.join();
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  // The job is gone: stop waiting for more input. A copy blocked on the
  // job's full stdin pipe ends with EPIPE now that it has no reader.
  while (::write(wake[1], "x", 1) < 0 && errno == EINTR) {
  }
  input.join();
  ::close(wake[0]);
  ::close(wake[1]);
  RelayOutcome outcome{
      .status = WIFEXITED(status)
          ? WEXITSTATUS(status)
          : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0),
      .failures = {}};
  for (auto* f : {&inputFailure, &outputFailure, &errorsFailure}) {
    if (*f) {
      outcome.failures.push_back(**f);
    }
  }
  return outcome;
}

int exitStatus(const RelayOutcome& outcome) {
  if (outcome.status == 0 && !outcome.failures.empty()) {
    return 1;
  }
  return outcome.status;
}

} // namespace ReliefRun
} // namespace Oomd
