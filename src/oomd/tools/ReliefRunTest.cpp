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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <string>
#include <thread>
#include <variant>

#include "oomd/plugins/BoundCgroupKill.h"
#include "oomd/tools/ReliefRunLib.h"

using namespace Oomd;
using namespace Oomd::ReliefRun;
using ::testing::Contains;
using ::testing::ElementsAre;

TEST(ReliefRunTest, UnifiedCgroupPath) {
  EXPECT_EQ(
      unifiedCgroupPath("0::/relief.slice/a.service\n"),
      std::optional<std::string>("/relief.slice/a.service"));
  EXPECT_EQ(
      unifiedCgroupPath("12:pids:/x\n0::/relief.slice/j.service\n"),
      std::optional<std::string>("/relief.slice/j.service"));
  EXPECT_EQ(unifiedCgroupPath("12:pids:/x\n"), std::nullopt);
  EXPECT_EQ(unifiedCgroupPath(""), std::nullopt);
}

TEST(ReliefRunTest, OnlyTheNamedServiceDirectlyInTheReliefSlice) {
  EXPECT_EQ(
      reliefServiceRefusal("/relief.slice/j-1.service", "j-1.service"),
      std::nullopt);
  // Another unit's cgroup, a nested cgroup, a user manager's slice, a scope
  EXPECT_NE(
      reliefServiceRefusal("/relief.slice/other.service", "j-1.service"),
      std::nullopt);
  EXPECT_NE(
      reliefServiceRefusal("/relief.slice/j-1.service/x", "j-1.service"),
      std::nullopt);
  EXPECT_NE(
      reliefServiceRefusal(
          "/user.slice/user-1000.slice/user@1000.service/relief.slice/"
          "j-1.service",
          "j-1.service"),
      std::nullopt);
  EXPECT_NE(
      reliefServiceRefusal("/relief.slice/j-1.scope", "j-1.scope"),
      std::nullopt);
  EXPECT_NE(
      reliefServiceRefusal("/relief.slice/a/b.service", "a/b.service"),
      std::nullopt);
}

TEST(ReliefRunTest, UnitNames) {
  EXPECT_EQ(
      unitName("/usr/bin/cargo", "0a1b2c3d"), "relief-cargo-0a1b2c3d.service");
  EXPECT_EQ(unitName("my tool;rm", "ff"), "relief-my_tool_rm-ff.service");
  EXPECT_EQ(unitName("", "ff"), "relief-job-ff.service");
  EXPECT_EQ(
      unitName(std::string(100, 'a'), "ff").size(),
      std::string("relief--ff.service").size() + 64);
}

TEST(ReliefRunTest, OwnerReferencesSurviveUnitParsing) {
  EXPECT_TRUE(isLauncherOwnerRef("terminal:1000:/dev/pts/3:4242"));
  EXPECT_TRUE(isLauncherOwnerRef("board-active/t_00000000"));
  for (const std::string bad :
       {"", "a b", "a%b", "a$b", "a\"b", "a'b", "a\\b", "a;b", "a\tb"}) {
    EXPECT_FALSE(isLauncherOwnerRef(bad)) << bad;
  }
  EXPECT_FALSE(isLauncherOwnerRef(std::string(201, 'a')));
  // Every launcher reference is also a valid engine reference.
  EXPECT_TRUE(BoundKill::isValidOwnerRef("terminal:1000:/dev/pts/3:4242"));
}

TEST(ReliefRunTest, PassedEnvironment) {
  for (const auto* name :
       {"PATH", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"}) {
    EXPECT_TRUE(isPassedEnvName(name)) << name;
  }
  for (const auto* name :
       {"LD_PRELOAD",
        "HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "SSH_AUTH_SOCK",
        "LC_",
        "LC_all",
        "PATHX"}) {
    EXPECT_FALSE(isPassedEnvName(name)) << name;
  }
}

TEST(ReliefRunTest, WorkingDirectoryIsTheOnlyWritablePlace) {
  const std::string home = "/home/user";
  EXPECT_EQ(cwdRefusal("/home/user/project", home), std::nullopt);
  EXPECT_EQ(cwdRefusal("/srv/build", home), std::nullopt);
  for (const std::string bad :
       {"/",
        "/home",
        "/home/user",
        "relative",
        "/home/user/a b",
        "/home/user/a%b",
        "/home/user/$x",
        "/home/user/a\"b"}) {
    EXPECT_NE(cwdRefusal(bad, home), std::nullopt) << bad;
  }
}

TEST(ReliefRunTest, StartArgvIsAContainedNonRestartingService) {
  const StartRequest req{
      .self = "/bin/oomd-relief-run",
      .unit = "relief-make-1.service",
      .uid = 1000,
      .gid = 100,
      .owner = "terminal:1000:/dev/pts/3:7",
      .cwd = "/home/user/project",
      .env = {"PATH=/bin", "TERM=xterm"},
      .tty = true,
      .job = {"make", "-j8"}};
  const auto argv = startArgv(req);
  // A package may pin systemd-run to an absolute path.
  EXPECT_TRUE(argv.front().ends_with("systemd-run")) << argv.front();
  for (const std::string expected :
       {"--wait",
        "--pty",
        "--collect",
        "--expand-environment=no",
        "--unit=relief-make-1.service",
        "--slice=relief.slice",
        "--uid=1000",
        "--gid=100",
        "--working-directory=/home/user/project",
        "--property=ExecStartPre=-+/bin/oomd-relief-run --admit "
        "relief-make-1.service --owner terminal:1000:/dev/pts/3:7 --uid 1000",
        "--property=Restart=no",
        "--property=NoNewPrivileges=yes",
        "--property=RestrictSUIDSGID=yes",
        "--property=RestrictAddressFamilies=AF_ALG",
        "--property=SystemCallArchitectures=native",
        "--property=SystemCallFilter=~@debug @mount @module @raw-io @reboot "
        "@swap @cpu-emulation @obsolete io_uring_setup io_uring_enter "
        "io_uring_register pidfd_getfd",
        "--property=SystemCallErrorNumber=EPERM",
        "--property=PrivateNetwork=yes",
        "--property=PrivateIPC=yes",
        "--property=RestrictNamespaces=yes",
        "--property=LockPersonality=yes",
        "--property=RestrictRealtime=yes",
        "--property=PrivatePIDs=yes",
        "--property=ProtectProc=invisible",
        "--property=ProcSubset=pid",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=read-only",
        "--property=ProtectControlGroups=yes",
        "--property=PrivateTmp=yes",
        "--property=DevicePolicy=closed",
        "--property=DeviceAllow=char-pts rw",
        "--property=DeviceAllow=/dev/tty rw",
        "--property=InaccessiblePaths=-/dev/shm -/dev/mqueue -/dev/hugepages",
        "--property=ProtectKernelTunables=yes",
        "--property=ProtectKernelModules=yes",
        "--property=ProtectKernelLogs=yes",
        "--property=ProtectClock=yes",
        "--property=ProtectHostname=yes",
        "--property=ReadWritePaths=/home/user/project",
        "--setenv=PATH=/bin",
        "--setenv=TERM=xterm"}) {
    EXPECT_THAT(argv, Contains(expected));
  }
  // No delegation, so the job cannot create child cgroups
  for (const auto& a : argv) {
    EXPECT_EQ(a.find("Delegate"), std::string::npos) << a;
  }
  // The launcher's PID 1 and then the job, verbatim, after "--"
  const auto dashes = std::find(argv.begin(), argv.end(), "--");
  ASSERT_NE(dashes, argv.end());
  EXPECT_THAT(
      std::vector<std::string>(dashes + 1, argv.end()),
      ElementsAre("/bin/oomd-relief-run", "--init", "--", "make", "-j8"));
  EXPECT_THAT(startArgv({.tty = false, .job = {"x"}}), Contains("--pipe"));
}

TEST(ReliefRunTest, AdmissionRoundTripsThroughTheEnginesParser) {
  const BoundKill::Admission admission{
      .cgroupId = 5390,
      .uid = 1000,
      .invocation = "0123456789abcdef0123456789abcdef",
      .owner = "terminal:1000:/dev/pts/3:4242",
      .workClass = BoundKill::WorkClass::IO_PRODUCER,
      .policy = "0c5b8vw40dy178xlpddw65q9gf1h2186",
      .profile = "fixture-writer"};
  const auto record = BoundKill::formatAdmission(admission);
  EXPECT_EQ(
      record,
      "v2 cgroup_id=5390 uid=1000 "
      "invocation=0123456789abcdef0123456789abcdef "
      "owner=terminal:1000:/dev/pts/3:4242 class=io-producer "
      "policy=0c5b8vw40dy178xlpddw65q9gf1h2186 profile=fixture-writer");
  const auto parsed = BoundKill::parseAdmission(record);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->cgroupId, 5390);
  EXPECT_EQ(parsed->uid, 1000);
  EXPECT_EQ(parsed->invocation, admission.invocation);
  EXPECT_EQ(parsed->owner, admission.owner);
  EXPECT_EQ(parsed->workClass, BoundKill::WorkClass::IO_PRODUCER);
  EXPECT_EQ(parsed->policy, admission.policy);
  EXPECT_EQ(parsed->profile, admission.profile);
}

namespace {
constexpr auto kWriter =
    "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-relief-io-writer/bin/relief-io-writer";
constexpr auto kCwd = "/home/user/jobs/writer";
std::string policyWith(const std::string& profiles) {
  return R"({"version": 1, "profiles": [)" + profiles + "]}";
}
std::string entry(
    const std::string& name = "fixture-writer",
    const std::string& cls = "io-producer",
    const std::string& path = kWriter,
    const std::string& argv = std::string("[\"") + kWriter + "\", \"8\"]",
    const std::string& cwd = kCwd) {
  return R"({"name": ")" + name + R"(", "class": ")" + cls +
      R"(", "path": ")" + path + R"(", "argv": )" + argv + R"(, "cwd": ")" +
      cwd + R"("})";
}
} // namespace

TEST(ReliefRunTest, PolicyIsStrict) {
  auto empty = parsePolicy(policyWith(""));
  ASSERT_TRUE(std::holds_alternative<std::vector<Profile>>(empty));
  EXPECT_TRUE(std::get<std::vector<Profile>>(empty).empty());

  auto two = parsePolicy(policyWith(
      entry() + "," +
      entry("fixture-alloc", "general", kWriter,
            std::string("[\"") + kWriter + "\", \"9\"]")));
  ASSERT_TRUE(std::holds_alternative<std::vector<Profile>>(two))
      << std::get<std::string>(two);
  const auto& profiles = std::get<std::vector<Profile>>(two);
  ASSERT_EQ(profiles.size(), 2);
  EXPECT_EQ(profiles[0].name, "fixture-writer");
  EXPECT_EQ(profiles[0].workClass, BoundKill::WorkClass::IO_PRODUCER);
  EXPECT_EQ(profiles[0].path, kWriter);
  EXPECT_THAT(profiles[0].argv, ElementsAre(kWriter, "8"));
  EXPECT_EQ(profiles[0].cwd, kCwd);
  EXPECT_EQ(profiles[1].workClass, BoundKill::WorkClass::GENERAL);

  const std::string w(kWriter);
  const std::string a8 = "[\"" + w + "\", \"8\"]";
  for (const std::string& bad : std::vector<std::string>{
           "",
           "[]",
           "{}",
           "not json",
           R"({"version": 1})",
           R"({"profiles": []})",
           R"({"version": 2, "profiles": []})",
           R"({"version": "1", "profiles": []})",
           R"({"version": 1, "profiles": {}})",
           R"({"version": 1, "profiles": [], "extra": true})",
           R"({"version": 1, "version": 1, "profiles": []})",
           // The earlier I/O-only shape
           R"({"version": 1, "io_producers": []})",
           policyWith(entry()) + " trailing",
           // Missing or extra keys
           policyWith(R"({"name": "a", "class": "general", "path": ")" + w +
                      R"(", "argv": [")" + w + R"("]})"),
           policyWith(R"({"name": "a", "class": "general", "path": ")" + w +
                      R"(", "argv": [")" + w +
                      R"("], "cwd": "/home/user/j", "stdio": "any"})"),
           // Unknown or missing class: never a fallback class
           policyWith(entry("a", "io")),
           policyWith(entry("a", "")),
           policyWith(entry("a", "unknown")),
           policyWith(entry("Bad_Name")),
           policyWith(entry("-lead")),
           policyWith(entry() + "," + entry()),
           // The same command in the same directory twice
           policyWith(entry() + "," + entry("other-name", "general")),
           policyWith(entry("a", "general", "/usr/bin/relief-io-writer")),
           policyWith(entry("a", "general", "relief-io-writer")),
           policyWith(entry("a", "general", "/nix/store/x/../../bin/dd")),
           policyWith(entry("a", "general", w, "[]")),
           policyWith(entry("a", "general", w, "[\"\"]")),
           policyWith(entry("a", "general", w, "[1]")),
           policyWith(entry("a", "general", w, "\"" + w + "\"")),
           // argv[0] other than the path
           policyWith(entry("a", "general", w, "[\"relief-io-writer\", \"8\"]")),
           // Working directories that are not one plain directory
           policyWith(entry("a", "general", w, a8, "")),
           policyWith(entry("a", "general", w, a8, "/")),
           policyWith(entry("a", "general", w, a8, "relative/dir")),
           policyWith(entry("a", "general", w, a8, "/home/user/../root")),
           policyWith(entry("a", "general", w, a8, "/home/user/j/")),
           policyWith(entry("a", "general", w, a8, "/home/user/a b")),
           // Generic interpreters and executors are never profiles
           policyWith(entry(
               "a", "general",
               "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-bash/bin/bash",
               "[\"bash\", \"-c\", \"dd\"]")),
           policyWith(entry(
               "a", "io-producer",
               "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-p/bin/python3.13",
               "[\"python3\", \"w.py\"]")),
           policyWith(entry(
               "a", "general",
               "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-c/bin/env",
               "[\"env\", \"dd\"]")),
       }) {
    EXPECT_TRUE(std::holds_alternative<std::string>(parsePolicy(bad)))
        << bad;
  }
}

TEST(ReliefRunTest, PolicyIdIsTheStoreHashOfAStoreFile) {
  EXPECT_EQ(
      policyIdOfStorePath(
          "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-policy.json"),
      "0c5b8vw40dy178xlpddw65q9gf1h2186");
  for (const std::string& bad : std::vector<std::string>{
           "/etc/emergency-relief/policy.json",
           "/tmp/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-x",
           "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186",
           "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-",
           "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-dir/io.json",
           "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h218e-x",  // 'e' not base32
           "/nix/store/short-x",
       }) {
    EXPECT_FALSE(policyIdOfStorePath(bad)) << bad;
  }
}

TEST(ReliefRunTest, ExecStartFromTheManager) {
  const std::string w(kWriter);
  auto ok = parseExecStart(
      R"j({"type":"a(sasbttttuii)","data":[[")j" + w + R"j(",[")j" + w +
      R"j(","8"],false,0,0,0,0,0,0,0]]})j");
  ASSERT_TRUE(std::holds_alternative<ExecCommand>(ok))
      << std::get<std::string>(ok);
  EXPECT_EQ(std::get<ExecCommand>(ok).path, w);
  EXPECT_THAT(std::get<ExecCommand>(ok).argv, ElementsAre(w, "8"));

  for (const std::string& bad : std::vector<std::string>{
           "",
           R"j({"type":"a(sasbttttuii)","data":[]})j",
           R"j({"type":"a(sasbttttuii)","data":[["/a",["/a"],false,0,0,0,0,0,0,0],["/b",["/b"],false,0,0,0,0,0,0,0]]})j",
           R"j({"type":"as","data":[["/a",["/a"],false,0,0,0,0,0,0,0]]})j",
           R"j({"type":"a(sasbttttuii)","data":[["/a",[],false,0,0,0,0,0,0,0]]})j",
           R"j({"type":"a(sasbttttuii)","data":[["a",["a"],false,0,0,0,0,0,0,0]]})j",
           R"j({"type":"a(sasbttttuii)","data":[["/a",["/a"]]]})j",
       }) {
    EXPECT_TRUE(std::holds_alternative<std::string>(parseExecStart(bad)))
        << bad;
  }
}

TEST(ReliefRunTest, UnitObjectPath) {
  EXPECT_EQ(
      unitObjectPath("relief-relief-io-writer-0a1b2c3d.service"),
      "/org/freedesktop/systemd1/unit/"
      "relief_2drelief_2dio_2dwriter_2d0a1b2c3d_2eservice");
  EXPECT_EQ(unitObjectPath("1x.service"), "/org/freedesktop/systemd1/unit/_31x_2eservice");
}

TEST(ReliefRunTest, StringPropertyFromTheManager) {
  EXPECT_EQ(
      parseStringProperty(R"({"type":"s","data":"/home/user/jobs/w"})"),
      "/home/user/jobs/w");
  EXPECT_FALSE(parseStringProperty(R"({"type":"as","data":["/x"]})"));
  EXPECT_FALSE(parseStringProperty(R"({"type":"s","data":1})"));
  EXPECT_FALSE(parseStringProperty(""));
}

TEST(ReliefRunTest, JobComesOnlyFromTheLaunchersOwnInit) {
  const std::string self = "/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-oomd/bin/oomd-relief-run";
  const std::string w(kWriter);
  auto job = jobOfExecStart(
      {.path = self, .argv = {self, "--init", "--", w, "8"}}, self);
  ASSERT_TRUE(job);
  EXPECT_THAT(*job, ElementsAre(w, "8"));
  for (const ExecCommand& other : std::vector<ExecCommand>{
           // The job directly, without the launcher's init
           {.path = w, .argv = {w, "8"}},
           // Another binary claiming the init form
           {.path = w, .argv = {self, "--init", "--", w, "8"}},
           {.path = self, .argv = {w, "--init", "--", w, "8"}},
           {.path = self, .argv = {self, "--init", w, "8"}},
           {.path = self, .argv = {self, "--admit", "--", w, "8"}},
           {.path = self, .argv = {self, "--init", "--"}},
       }) {
    EXPECT_FALSE(jobOfExecStart(other, self));
  }
}

TEST(ReliefRunTest, OnlyAnExactProfileIsAdmitted) {
  const std::string w(kWriter);
  const std::vector<Profile> profiles{
      {.name = "fixture-writer",
       .workClass = BoundKill::WorkClass::IO_PRODUCER,
       .path = w,
       .argv = {w, "8"},
       .cwd = kCwd},
      {.name = "fixture-alloc",
       .workClass = BoundKill::WorkClass::GENERAL,
       .path = w,
       .argv = {w, "9"},
       .cwd = kCwd}};
  const auto* writer = matchProfile(profiles, {w, "8"}, kCwd);
  ASSERT_NE(writer, nullptr);
  EXPECT_EQ(writer->name, "fixture-writer");
  EXPECT_EQ(writer->workClass, BoundKill::WorkClass::IO_PRODUCER);
  const auto* alloc = matchProfile(profiles, {w, "9"}, kCwd);
  ASSERT_NE(alloc, nullptr);
  EXPECT_EQ(alloc->workClass, BoundKill::WorkClass::GENERAL);
  for (const std::vector<std::string>& other : std::vector<std::vector<std::string>>{
           {w, "7"},
           {w},
           {w, "8", "extra"},
           {"relief-io-writer", "8"},
           // The same arguments under another executable (a shared
           // multi-call binary, or a copy elsewhere)
           {"/nix/store/0c5b8vw40dy178xlpddw65q9gf1h2186-c/bin/coreutils", "8"},
           {},
       }) {
    EXPECT_EQ(matchProfile(profiles, other, kCwd), nullptr);
  }
  // The profile's command in another directory is not the profile.
  EXPECT_EQ(
      matchProfile(profiles, {w, "8"}, "/home/user/jobs/other"),
      nullptr);
  // An empty policy admits nothing.
  EXPECT_EQ(matchProfile({}, {w, "8"}, kCwd), nullptr);
}

namespace {

struct RelayRun {
  // How the relay process ended: its exit status, or -signal
  int ended = 0;
  std::string out;
  std::string err;
  size_t inputWritten = 0;
  // The relay's failures, one per line
  std::string failures;
};

/*
 * In a child process: runs relay, writes its failures to @param report one
 * per line and returns the launcher's exit status (200 if it could not
 * start).
 */
int relayInChild(
    const std::vector<std::string>& args,
    CallerStreams caller,
    int report) {
  const auto r = relay(args, caller);
  if (!std::holds_alternative<RelayOutcome>(r)) {
    return 200;
  }
  const auto& outcome = std::get<RelayOutcome>(r);
  for (const auto& f : outcome.failures) {
    const std::string line = f + "\n";
    (void)!::write(report, line.data(), line.size());
  }
  return exitStatus(outcome);
}

std::string readAll(int fd) {
  std::string all;
  char buf[65536];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return all;
    }
    all.append(buf, static_cast<size_t>(n));
  }
}

/*
 * Runs relay(@param args) in a child process whose caller streams are pipes
 * of this test, with a 20 s alarm so that a stall fails instead of hanging.
 * Writes @param input from its own thread, then closes stdin unless
 * @param keepStdinOpen. Reads stderr and stdout concurrently, or, with
 * @param stdoutAfterStderr, reads stdout only once stderr contains it.
 */
RelayRun runRelay(
    const std::vector<std::string>& args,
    const std::string& input,
    bool keepStdinOpen = false,
    const std::string& stdoutAfterStderr = "") {
  ::signal(SIGPIPE, SIG_IGN);
  int in[2], out[2], err[2], report[2];
  EXPECT_EQ(::pipe2(report, O_CLOEXEC), 0);
  EXPECT_EQ(::pipe2(in, O_CLOEXEC), 0);
  EXPECT_EQ(::pipe2(out, O_CLOEXEC), 0);
  EXPECT_EQ(::pipe2(err, O_CLOEXEC), 0);
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::close(in[1]);
    ::close(out[0]);
    ::close(err[0]);
    ::close(report[0]);
    ::alarm(20);
    ::_exit(relayInChild(args, {in[0], out[1], err[1]}, report[1]));
  }
  ::close(report[1]);
  ::close(in[0]);
  ::close(out[1]);
  ::close(err[1]);
  RelayRun run;
  std::atomic<size_t> written{0};
  std::thread writer([&] {
    size_t done = 0;
    while (done < input.size()) {
      const ssize_t n =
          ::write(in[1], input.data() + done, input.size() - done);
      if (n <= 0) {
        break;
      }
      done += static_cast<size_t>(n);
    }
    written = done;
    if (!keepStdinOpen) {
      ::close(in[1]);
    }
  });
  std::string err_;
  std::thread errReader;
  if (stdoutAfterStderr.empty()) {
    errReader = std::thread([&] { err_ = readAll(err[0]); });
    run.out = readAll(out[0]);
    errReader.join();
  } else {
    char buf[4096];
    while (err_.find(stdoutAfterStderr) == std::string::npos) {
      const ssize_t n = ::read(err[0], buf, sizeof buf);
      if (n <= 0) {
        break;
      }
      err_.append(buf, static_cast<size_t>(n));
    }
    run.out = readAll(out[0]);
    err_ += readAll(err[0]);
  }
  run.err = err_;
  run.failures = readAll(report[0]);
  ::close(report[0]);
  int status = 0;
  ::waitpid(pid, &status, 0);
  run.ended = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
  if (keepStdinOpen) {
    ::close(in[1]);
  }
  writer.join();
  run.inputWritten = written;
  ::close(out[0]);
  ::close(err[0]);
  return run;
}

const std::string kMiB(1 << 20, 'I');

} // namespace

// Reviewer 17910's ER-RELAY-01 counterexample: the job writes 1 MiB before it
// reads 1 MiB of input. One thread copying both directions with blocking
// writes stalled here with 0 bytes delivered.
TEST(RelayTest, JobWritingBeforeReadingGetsAllOutputAndAllInput) {
  const auto run = runRelay(
      {"/bin/sh", "-c", "head -c 1048576 /dev/zero; wc -c >&2"}, kMiB);
  EXPECT_EQ(run.ended, 0);
  EXPECT_EQ(run.out, std::string(1 << 20, '\0'));
  EXPECT_EQ(run.err, "1048576\n");
  EXPECT_EQ(run.inputWritten, kMiB.size());
  EXPECT_EQ(run.failures, "");
}

// The caller reads stdout only after the job has consumed all input and said
// so on stderr, while the job's 1 MiB of stdout is already blocked on that
// unread stream: input and stderr keep flowing.
TEST(RelayTest, AnUnreadStdoutStallsNeitherInputNorStderr) {
  const auto run = runRelay(
      {"/bin/sh",
       "-c",
       "head -c 1048576 /dev/zero & echo drained=$(wc -c) >&2; wait"},
      kMiB,
      false,
      "drained=1048576\n");
  EXPECT_EQ(run.ended, 0);
  EXPECT_EQ(run.err, "drained=1048576\n");
  EXPECT_EQ(run.out.size(), size_t{1} << 20);
}

// A job that stops reading early: the relay stops taking input, ends with
// the job and reports its status; it does not drain the caller's input.
TEST(RelayTest, AJobThatStopsReadingEndsTheRelay) {
  const auto run = runRelay(
      {"/bin/sh", "-c", "head -c 10 >/dev/null; exec 0<&-; echo ok; exit 3"},
      kMiB);
  EXPECT_EQ(run.ended, 3);
  EXPECT_EQ(run.out, "ok\n");
  EXPECT_LT(run.inputWritten, kMiB.size());
  // The job no longer reading its input is not a stream failure.
  EXPECT_EQ(run.failures, "");
}

// The caller never closes stdin and the job never reads it: the relay still
// returns when the job ends.
TEST(RelayTest, AnOpenIdleStdinDoesNotHoldTheRelay) {
  const auto run = runRelay({"/bin/sh", "-c", "echo hi"}, "", true);
  EXPECT_EQ(run.ended, 0);
  EXPECT_EQ(run.out, "hi\n");
}

TEST(RelayTest, UnstartableProgramIs127) {
  const auto run = runRelay({"/nonexistent/program"}, "");
  EXPECT_EQ(run.ended, 127);
}

// A backgrounded command in a non-interactive shell: stdin /dev/null, and
// stdout and stderr one regular file (">file 2>&1"). Copying each stream
// with splice(2) wrote both at the same file offset, losing "out".
TEST(RelayTest, DevNullInputAndOneFileForBothOutputs) {
  ::signal(SIGPIPE, SIG_IGN);
  char path[] = "/tmp/relay-file-XXXXXX";
  const int file = ::mkstemp(path);
  ASSERT_GE(file, 0);
  const int null = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
  ASSERT_GE(null, 0);
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::alarm(20);
    ::_exit(relayInChild(
        {"/bin/sh", "-c", "echo out; echo err >&2; wc -c >&2"},
        {null, file, file},
        -1));
  }
  int status = 0;
  ::waitpid(pid, &status, 0);
  EXPECT_TRUE(WIFEXITED(status)) << "signal " << WTERMSIG(status);
  EXPECT_EQ(WEXITSTATUS(status), 0);
  std::string all;
  char buf[256];
  ssize_t n;
  ::lseek(file, 0, SEEK_SET);
  while ((n = ::read(file, buf, sizeof buf)) > 0) {
    all.append(buf, static_cast<size_t>(n));
  }
  EXPECT_THAT(all, ::testing::HasSubstr("out\n"));
  EXPECT_THAT(all, ::testing::HasSubstr("err\n"));
  EXPECT_THAT(all, ::testing::HasSubstr("0\n"));
  ::close(file);
  ::close(null);
  ::unlink(path);
}

namespace {

struct Ended {
  int exit;
  std::string failures;
};

// relay(@param args) in a child process with the given caller streams
Ended relayWith(const std::vector<std::string>& args, CallerStreams caller) {
  ::signal(SIGPIPE, SIG_IGN);
  int report[2];
  EXPECT_EQ(::pipe2(report, O_CLOEXEC), 0);
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::close(report[0]);
    ::alarm(20);
    ::_exit(relayInChild(args, caller, report[1]));
  }
  ::close(report[1]);
  Ended ended;
  ended.failures = readAll(report[0]);
  ::close(report[0]);
  int status = 0;
  ::waitpid(pid, &status, 0);
  ended.exit = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
  return ended;
}

} // namespace

// Reviewer 17910's ER-RELAY-03: a job whose output cannot be written (stdout
// on /dev/full) succeeded through the relay with the output silently lost.
// Its own write to a direct /dev/full fails.
TEST(RelayTest, AFailedStdoutWriteIsReportedAndNotSuccess) {
  const int full = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  ASSERT_GE(full, 0);
  const auto ended =
      relayWith({"/bin/sh", "-c", "printf abcd"}, {null, full, null});
  EXPECT_EQ(ended.exit, 1);
  EXPECT_EQ(ended.failures, "writing stdout: No space left on device\n");
  ::close(full);
  ::close(null);
}

TEST(RelayTest, AFailedStderrWriteIsReportedAndNotSuccess) {
  const int full = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  const auto ended =
      relayWith({"/bin/sh", "-c", "echo e >&2"}, {null, null, full});
  EXPECT_EQ(ended.exit, 1);
  EXPECT_EQ(ended.failures, "writing stderr: No space left on device\n");
  ::close(full);
  ::close(null);
}

// The job's own failure status is kept; the stream failure is still reported.
TEST(RelayTest, TheJobsOwnFailureStatusIsKept) {
  const int full = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  const auto ended =
      relayWith({"/bin/sh", "-c", "printf abcd; exit 3"}, {null, full, null});
  EXPECT_EQ(ended.exit, 3);
  EXPECT_EQ(ended.failures, "writing stdout: No space left on device\n");
  ::close(full);
  ::close(null);
}

// Input that cannot be read is not a clean end of input.
TEST(RelayTest, AFailedInputReadIsReportedAndNotSuccess) {
  const int dir = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  ASSERT_GE(dir, 0);
  const auto ended =
      relayWith({"/bin/sh", "-c", "cat >/dev/null"}, {dir, null, null});
  EXPECT_EQ(ended.exit, 1);
  EXPECT_EQ(ended.failures, "reading the caller's stdin: Is a directory\n");
  ::close(dir);
  ::close(null);
}

// The caller's reader closing its end (as "| head" does) is not a failure:
// the job's status stands, as on a direct pipe.
TEST(RelayTest, AReaderClosingItsEndIsNotAFailure) {
  int out[2];
  ASSERT_EQ(::pipe2(out, O_CLOEXEC), 0);
  ::close(out[0]);
  const int null = ::open("/dev/null", O_RDWR | O_CLOEXEC);
  const auto ended =
      relayWith({"/bin/sh", "-c", "printf hi"}, {null, out[1], null});
  EXPECT_EQ(ended.exit, 0);
  EXPECT_EQ(ended.failures, "");
  ::close(out[1]);
  ::close(null);
}
