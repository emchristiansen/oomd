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

/*
 * oomd-relief-run: run one terminal job so that conservative emergency
 * relief may kill it as a whole.
 *
 *   oomd-relief-run [--owner REF] -- COMMAND [ARG...]
 *
 * 1. As the user: checks the request, then asks sudo to run step 2. REF
 *    defaults to terminal:<uid>:<tty>:<shell pid>.
 * 2. As root (sudo): starts COMMAND as a transient system service
 *    relief-<cmd>-<hex>.service in relief.slice, under the invoking user's
 *    uid (SUDO_UID, never an argument), contained so that it cannot reach a
 *    process manager or other broker that would start work outside its
 *    cgroup: no socket to another process, private network, no new
 *    privileges, writes only to its working directory and a private /tmp. The
 * cgroup is root's and not delegated, so the job cannot subdivide it, move into
 * or out of it, or alter its admission. It never restarts.
 * 3. As root, in the unit's own cgroup before COMMAND starts (ExecStartPre):
 *    writes the admission record, bound to the cgroup object, the manager's
 *    invocation of the unit, the task uid and REF, only when the job the
 *    manager will start (the arguments after `--init --` in its ExecStart,
 *    read from the manager) and its working directory are exactly the path,
 *    argument vector and directory of one profile of the root policy
 *    /etc/emergency-relief/policy.json. The record carries that profile's
 *    name and class (general or io-producer). Any other job is not admitted:
 *    there is no default class. The policy file is fixed; no option,
 *    variable or REF selects or changes it. A missing or invalid policy, or
 *    one with no profiles, admits nothing.
 *
 * The exit status is systemd-run's: the job's status when it exits, nonzero
 * when it is killed. Without a terminal, the job's streams are pipes this
 * process relays; if a relayed stream fails (a read or write error, not a
 * reader closing its end), the launcher says so and exits nonzero (1 if the
 * job itself succeeded). Nothing retries or resubmits it. If admission fails the
 * job still runs, unadmitted, and is never selected.
 *
 * Jobs that need the network, a socket, sudo or writes outside their
 * directory are outside this class: run them normally, unadmitted.
 *
 * The unit's command is `oomd-relief-run --init -- COMMAND [ARG...]`: the
 * launcher is PID 1 of the job's PID namespace and runs COMMAND (resolved to
 * an absolute path by step 2) as its child, so the job gets stop and
 * terminal signals as usual.
 *
 *   oomd-relief-run --check-policy < POLICY
 *
 * validates policy text with the root step's parser and prints its profiles,
 * for the deployment's build-time check. It reads only standard input and
 * admits nothing; the root step reads only the fixed policy path.
 */

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "oomd/plugins/BoundCgroupKill.h"
#include "oomd/tools/ReliefRunLib.h"
#include "oomd/util/Util.h"

using namespace Oomd;

extern char** environ;

namespace {

constexpr auto kName = "oomd-relief-run";

int usage() {
  std::cerr << "usage: " << kName << " [--owner REF] -- COMMAND [ARG...]\n";
  return 2;
}

int fail(const std::string& why, int code = 1) {
  std::cerr << kName << ": " << why << "\n";
  return code;
}

[[noreturn]] void execOrDie(const std::vector<std::string>& args) {
  std::vector<char*> argv;
  for (const auto& a : args) {
    argv.push_back(const_cast<char*>(a.c_str()));
  }
  argv.push_back(nullptr);
  ::execvp(argv[0], argv.data());
  std::cerr << kName << ": cannot run " << args[0] << ": "
            << std::strerror(errno) << "\n";
  std::exit(127);
}

std::string randomSuffix() {
  std::array<unsigned char, 4> bytes{};
  if (::getrandom(bytes.data(), bytes.size(), 0) !=
      static_cast<ssize_t>(bytes.size())) {
    return std::to_string(::getpid());
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  for (unsigned char b : bytes) {
    out += kHex[b >> 4];
    out += kHex[b & 0xf];
  }
  return out;
}

std::optional<std::string> selfPath() {
  std::array<char, PATH_MAX> buf{};
  const ssize_t len = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
  if (len <= 0) {
    return std::nullopt;
  }
  return std::string(buf.data(), static_cast<size_t>(len));
}

std::optional<std::string> readText(const std::string& path) {
  std::ifstream in(path);
  if (!in) {
    return std::nullopt;
  }
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::optional<std::string> getXattr(const std::string& path, const char* name) {
  std::array<char, 512> buf{};
  const ssize_t len = ::getxattr(path.c_str(), name, buf.data(), buf.size());
  if (len < 0) {
    return std::nullopt;
  }
  return std::string(buf.data(), static_cast<size_t>(len));
}

// Runs @param args (no shell) and returns its standard output if it exits 0
std::optional<std::string> runCapture(const std::vector<std::string>& args) {
  int fds[2];
  if (::pipe2(fds, O_CLOEXEC) != 0) {
    return std::nullopt;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(fds[0]);
    ::close(fds[1]);
    return std::nullopt;
  }
  if (pid == 0) {
    ::dup2(fds[1], STDOUT_FILENO);
    std::vector<char*> argv;
    for (const auto& a : args) {
      argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    ::_exit(127);
  }
  ::close(fds[1]);
  std::string out;
  std::array<char, 4096> buf{};
  ssize_t n;
  while ((n = ::read(fds[0], buf.data(), buf.size())) > 0 ||
         (n < 0 && errno == EINTR)) {
    if (n > 0) {
      out.append(buf.data(), static_cast<size_t>(n));
    }
  }
  ::close(fds[0]);
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return std::nullopt;
  }
  return out;
}

struct Policy {
  // The policy file's store hash, recorded with each admission
  std::string id;
  std::vector<ReliefRun::Profile> profiles;
};

// The root policy, or why it admits nothing
std::variant<std::string, Policy> loadPolicy() {
  std::array<char, PATH_MAX> real{};
  if (::realpath(ReliefRun::kPolicyPath, real.data()) == nullptr) {
    return std::string("no policy at ") + ReliefRun::kPolicyPath;
  }
  const auto id = ReliefRun::policyIdOfStorePath(real.data());
  if (!id) {
    return std::string("policy ") + real.data() +
        " is not a file in the Nix store";
  }
  struct ::stat st;
  if (::stat(real.data(), &st) != 0 || !S_ISREG(st.st_mode) ||
      st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return std::string("policy ") + real.data() +
        " is not a root-owned read-only file";
  }
  const auto text = readText(real.data());
  if (!text) {
    return std::string("cannot read policy ") + real.data();
  }
  auto parsed = ReliefRun::parsePolicy(*text);
  if (auto* why = std::get_if<std::string>(&parsed)) {
    return "invalid policy " + std::string(real.data()) + ": " + *why;
  }
  return Policy{
      .id = *id,
      .profiles = std::move(std::get<std::vector<ReliefRun::Profile>>(parsed))};
}

// A property of @param unit's service object, as busctl prints it
std::optional<std::string> serviceProperty(
    const std::string& unit,
    const std::string& property) {
  return runCapture(
      {ReliefRun::kBusctl,
       "--system",
       "--json=short",
       "get-property",
       "org.freedesktop.systemd1",
       ReliefRun::unitObjectPath(unit),
       "org.freedesktop.systemd1.Service",
       property});
}

std::optional<uint32_t> parseId(const char* str) {
  if (str == nullptr || *str == '\0') {
    return std::nullopt;
  }
  char* end = nullptr;
  errno = 0;
  const unsigned long v = std::strtoul(str, &end, 10);
  if (errno != 0 || *end != '\0' || v > UINT32_MAX) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(v);
}

// Step 1, as the user
int request(
    std::optional<std::string> owner,
    const std::vector<std::string>& job) {
  if (::geteuid() == 0) {
    return fail("run this as the job's user; it asks sudo for the root step");
  }
  if (!owner) {
    const char* tty = ::ttyname(STDIN_FILENO);
    owner = "terminal:" + std::to_string(::getuid()) + ":" +
        (tty ? std::string(tty) : std::string("notty")) + ":" +
        std::to_string(::getppid());
  }
  if (!ReliefRun::isLauncherOwnerRef(*owner)) {
    return fail("--owner must be 1-200 characters of [A-Za-z0-9._:/@+-]", 2);
  }
  std::array<char, PATH_MAX> cwd{};
  if (::getcwd(cwd.data(), cwd.size()) == nullptr) {
    return fail(
        std::string("cannot read the working directory: ") +
        std::strerror(errno));
  }
  const auto self = selfPath();
  if (!self) {
    return fail("cannot resolve /proc/self/exe", 127);
  }
  std::vector<std::string> argv{
      "sudo", "--", *self, "--start", "--owner", *owner, "--cwd", cwd.data()};
  if (::isatty(STDIN_FILENO) && ::isatty(STDOUT_FILENO)) {
    argv.push_back("--tty");
  }
  for (char** e = environ; *e != nullptr; ++e) {
    const std::string entry(*e);
    const auto eq = entry.find('=');
    if (eq != std::string::npos &&
        ReliefRun::isPassedEnvName(entry.substr(0, eq))) {
      argv.push_back("--env");
      argv.push_back(entry);
    }
  }
  argv.push_back("--");
  argv.insert(argv.end(), job.begin(), job.end());
  execOrDie(argv);
}

std::optional<std::string> resolveCommand(
    const std::string& command,
    const std::string& cwd);

// Step 2, as root via sudo
int start(
    const std::string& owner,
    const std::string& cwd,
    const std::vector<std::string>& env,
    bool tty,
    const std::vector<std::string>& job) {
  if (::geteuid() != 0) {
    return fail(
        "--start is the root step; run " + std::string(kName) +
        " as the job's user");
  }
  const auto uid = parseId(std::getenv("SUDO_UID"));
  const auto gid = parseId(std::getenv("SUDO_GID"));
  if (!uid || !gid) {
    return fail("--start needs SUDO_UID and SUDO_GID from sudo");
  }
  if (*uid == 0) {
    return fail("jobs run as an unprivileged user, not root");
  }
  const struct ::passwd* pw = ::getpwuid(*uid);
  if (pw == nullptr || pw->pw_dir == nullptr) {
    return fail("no passwd entry for uid " + std::to_string(*uid));
  }
  if (!ReliefRun::isLauncherOwnerRef(owner)) {
    return fail("invalid owner reference", 2);
  }
  if (auto why = ReliefRun::cwdRefusal(cwd, pw->pw_dir)) {
    return fail(*why, 2);
  }
  std::array<char, PATH_MAX> real{};
  struct ::stat st;
  if (::realpath(cwd.c_str(), real.data()) == nullptr ||
      std::string(real.data()) != cwd || ::stat(cwd.c_str(), &st) != 0 ||
      !S_ISDIR(st.st_mode) || st.st_uid != *uid) {
    return fail(
        "working directory " + cwd +
            " must be a real directory owned by the job's user",
        2);
  }
  for (const auto& e : env) {
    const auto eq = e.find('=');
    if (eq == std::string::npos ||
        !ReliefRun::isPassedEnvName(e.substr(0, eq))) {
      return fail("refusing environment entry " + e, 2);
    }
  }
  const auto self = selfPath();
  if (!self) {
    return fail("cannot resolve /proc/self/exe", 127);
  }
  auto command = job;
  const auto resolved = resolveCommand(job[0], cwd);
  if (!resolved) {
    return fail("command not found: " + job[0], 127);
  }
  command[0] = *resolved;
  ReliefRun::StartRequest req{
      .self = *self,
      .unit = ReliefRun::unitName(job[0], randomSuffix()),
      .uid = *uid,
      .gid = *gid,
      .owner = owner,
      .cwd = cwd,
      .env = env,
      .tty = tty,
      .job = command};
  std::cerr << kName << ": starting " << req.unit << " owner=" << owner
            << " in " << cwd << "\n";
  if (tty) {
    // systemd-run allocates the job's own pseudo-terminal and forwards it.
    execOrDie(ReliefRun::startArgv(req));
  }
  const auto result = ReliefRun::relay(
      ReliefRun::startArgv(req), {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO});
  if (const auto* why = std::get_if<std::string>(&result)) {
    return fail(*why);
  }
  const auto& outcome = std::get<ReliefRun::RelayOutcome>(result);
  for (const auto& failure : outcome.failures) {
    std::cerr << kName << ": " << failure << "\n";
  }
  return ReliefRun::exitStatus(outcome);
}

// Step 3, as root in the unit's cgroup (ExecStartPre=+)
int admit(const std::string& unit, const std::string& owner, uid_t uid) {
  if (::geteuid() != 0) {
    return fail("--admit is the unit's root step");
  }
  if (uid == 0 || !ReliefRun::isLauncherOwnerRef(owner)) {
    return fail("not admitted: invalid task uid or owner reference");
  }
  const auto procCgroup = readText("/proc/self/cgroup");
  const auto path =
      procCgroup ? ReliefRun::unifiedCgroupPath(*procCgroup) : std::nullopt;
  if (!path) {
    return fail("not admitted: no cgroup v2 membership");
  }
  if (auto why = ReliefRun::reliefServiceRefusal(*path, unit)) {
    return fail("not admitted: " + *why);
  }
  const std::string dir = "/sys/fs/cgroup" + *path;
  struct ::stat st;
  if (::stat(dir.c_str(), &st) != 0 || st.st_uid != 0) {
    return fail("not admitted: " + dir + " is not root's");
  }
  // The manager's record of this invocation, as the engine will read it
  auto invocation = getXattr(dir, "trusted.invocation_id");
  if (!invocation) {
    invocation = getXattr(dir, "user.invocation_id");
  }
  const char* envInvocation = std::getenv("INVOCATION_ID");
  if (!invocation || !BoundKill::isInvocationId(*invocation) ||
      envInvocation == nullptr || *invocation != envInvocation) {
    return fail("not admitted: no matching manager invocation id on " + dir);
  }
  // Same-uid processes outside the job must not be able to attach to it,
  // nor it to them.
  const auto yama = readText("/proc/sys/kernel/yama/ptrace_scope");
  if (!yama || yama->empty() || (*yama)[0] < '1') {
    return fail("not admitted: kernel.yama.ptrace_scope must be at least 1");
  }
  auto policy = loadPolicy();
  if (auto* why = std::get_if<std::string>(&policy)) {
    return fail("not admitted: " + *why);
  }
  const auto& [policyId, profiles] = std::get<Policy>(policy);
  // What the manager itself will start, and where; not the request's text
  const auto execReply = serviceProperty(unit, "ExecStart");
  const auto cwdReply = serviceProperty(unit, "WorkingDirectory");
  if (!execReply || !cwdReply) {
    return fail("not admitted: cannot read " + unit + " from the manager");
  }
  auto command = ReliefRun::parseExecStart(*execReply);
  if (auto* why = std::get_if<std::string>(&command)) {
    return fail("not admitted: " + *why);
  }
  const auto cwd = ReliefRun::parseStringProperty(*cwdReply);
  if (!cwd) {
    return fail("not admitted: unreadable WorkingDirectory");
  }
  const auto self = selfPath();
  if (!self) {
    return fail("not admitted: cannot resolve /proc/self/exe");
  }
  const auto job =
      ReliefRun::jobOfExecStart(std::get<ReliefRun::ExecCommand>(command), *self);
  if (!job) {
    return fail("not admitted: the unit's command is not this launcher's");
  }
  const auto* profile = ReliefRun::matchProfile(profiles, *job, *cwd);
  if (profile == nullptr) {
    return fail(
        "not admitted: the command and working directory match no "
        "qualified profile of policy " +
        policyId);
  }
  const BoundKill::Admission admission{
      .cgroupId = static_cast<uint64_t>(st.st_ino),
      .uid = uid,
      .invocation = *invocation,
      .owner = owner,
      .workClass = profile->workClass,
      .policy = policyId,
      .profile = profile->name};
  const std::string record = BoundKill::formatAdmission(admission);
  if (!BoundKill::parseAdmission(record)) {
    return fail("not admitted: internal error formatting the record");
  }
  if (::setxattr(
          dir.c_str(),
          ReliefRun::kAdmissionXattr,
          record.data(),
          record.size(),
          XATTR_CREATE) != 0) {
    return fail(
        std::string("not admitted: cannot write admission: ") +
        std::strerror(errno));
  }
  if (getXattr(dir, ReliefRun::kAdmissionXattr) != record) {
    return fail("not admitted: the admission did not read back");
  }
  std::cerr << kName << ": admitted " << unit << " "
            << BoundKill::describe(admission) << "\n";
  return 0;
}

/*
 * The unit's main process: PID 1 of the job's PID namespace. Starts the job
 * (an absolute path, argv as given) as its child and reaps every process
 * until the job exits, then exits with the job's status. As PID 1 it ignores
 * signals it has no handler for, while the job, an ordinary process, gets
 * the manager's stop signal and the terminal's signals as usual.
 */
int init(const std::vector<std::string>& job) {
  if (::getpid() != 1) {
    return fail("--init runs only as PID 1 of the job's namespace", 2);
  }
  if (job.empty() || !job[0].starts_with("/")) {
    return fail("--init needs an absolute command", 2);
  }
  const pid_t child = ::fork();
  if (child < 0) {
    return fail(std::string("cannot fork: ") + std::strerror(errno));
  }
  if (child == 0) {
    std::vector<char*> argv;
    for (const auto& a : job) {
      argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    std::cerr << kName << ": cannot run " << job[0] << ": "
              << std::strerror(errno) << "\n";
    ::_exit(127);
  }
  for (;;) {
    int status = 0;
    const pid_t pid = ::waitpid(-1, &status, 0);
    if (pid < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail("lost the job");
    }
    if (pid == child) {
      if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
      }
      return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    }
  }
}

// The command as systemd-run would find it: a path as given (made absolute
// against @param cwd), or the first executable on the step's PATH
std::optional<std::string> resolveCommand(
    const std::string& command,
    const std::string& cwd) {
  if (command.find('/') != std::string::npos) {
    return command.starts_with("/") ? command : cwd + "/" + command;
  }
  const char* path = std::getenv("PATH");
  for (const auto& dir : Util::split(path ? path : "", ':')) {
    if (dir.empty()) {
      continue;
    }
    const std::string candidate = dir + "/" + command;
    struct ::stat st;
    if (::stat(candidate.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
        ::access(candidate.c_str(), X_OK) == 0) {
      return candidate;
    }
  }
  return std::nullopt;
}

// Build-time validation of policy text on stdin; never admits anything
int checkPolicy() {
  std::stringstream ss;
  ss << std::cin.rdbuf();
  auto parsed = ReliefRun::parsePolicy(ss.str());
  if (auto* why = std::get_if<std::string>(&parsed)) {
    return fail("invalid policy: " + *why);
  }
  for (const auto& p : std::get<std::vector<ReliefRun::Profile>>(parsed)) {
    std::cout << BoundKill::toString(p.workClass) << " profile " << p.name
              << ": " << p.path;
    for (const auto& a : p.argv) {
      std::cout << " [" << a << "]";
    }
    std::cout << " in " << p.cwd << "\n";
  }
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args(argv + 1, argv + argc);
  if (args.size() == 1 && args[0] == "--check-policy") {
    return checkPolicy();
  }
  if (args.size() >= 3 && args[0] == "--init" && args[1] == "--") {
    return init(std::vector<std::string>(args.begin() + 2, args.end()));
  }
  enum class Mode { REQUEST, START, ADMIT } mode = Mode::REQUEST;
  std::optional<std::string> owner;
  std::optional<std::string> cwd;
  std::optional<std::string> unit;
  std::optional<uint32_t> uid;
  std::vector<std::string> env;
  bool tty = false;
  size_t i = 0;
  for (; i < args.size(); ++i) {
    const auto& a = args[i];
    const bool hasValue = i + 1 < args.size();
    if (a == "--") {
      ++i;
      break;
    } else if (a == "--owner" && hasValue) {
      owner = args[++i];
    } else if (a == "--start") {
      mode = Mode::START;
    } else if (a == "--cwd" && hasValue) {
      cwd = args[++i];
    } else if (a == "--env" && hasValue) {
      env.push_back(args[++i]);
    } else if (a == "--tty") {
      tty = true;
    } else if (a == "--admit" && hasValue) {
      mode = Mode::ADMIT;
      unit = args[++i];
    } else if (a == "--uid" && hasValue) {
      uid = parseId(args[++i].c_str());
    } else {
      return usage();
    }
  }
  std::vector<std::string> job(args.begin() + static_cast<long>(i), args.end());

  switch (mode) {
    case Mode::ADMIT:
      if (!owner || !uid || !job.empty()) {
        return usage();
      }
      return admit(*unit, *owner, *uid);
    case Mode::START:
      if (!owner || !cwd || job.empty()) {
        return usage();
      }
      return start(*owner, *cwd, env, tty, job);
    case Mode::REQUEST:
      if (job.empty() || cwd || uid || tty || !env.empty()) {
        return usage();
      }
      return request(owner, job);
  }
  return usage();
}
