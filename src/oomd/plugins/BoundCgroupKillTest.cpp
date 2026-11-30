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

// Tests for the opt-in `bound_cgroup_kill` mode of BaseKillPlugin. Fixture
// directories stand in for cgroupfs; the trusted bound-kill marker and the
// clock are faked.

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include "oomd/OomdContext.h"
#include "oomd/PluginConstructionContext.h"
#include "oomd/plugins/BaseKillPlugin.h"
#include "oomd/plugins/BoundCgroupKill.h"
#include "oomd/plugins/KillMemoryGrowth.h"
#include "oomd/util/Fixture.h"
#include "oomd/util/Fs.h"
#include "oomd/util/ScopeGuard.h"
#include "oomd/util/TestHelper.h"

using namespace Oomd;
using namespace testing;
using std::chrono::seconds;

namespace Oomd {

/*
 * Bound-mode kill plugin with a fake clock and in-memory stand-ins, keyed by
 * cgroup inode, for the trusted marker, the admission record and systemd's
 * invocation id xattrs. It records any per-PID kill so tests can assert that
 * none happens.
 */
class BoundKillMock : public BaseKillPlugin {
 public:
  int dumpMemoryStat(const CgroupContext& /* unused */) override {
    return 0;
  }
  int tryToKillPids(const std::vector<int>& pids) override {
    for (int pid : pids) {
      signalledPids.push_back(pid);
    }
    return static_cast<int>(pids.size());
  }
  int reapCgroupRecursively(const CgroupContext& /* unused */) override {
    ++reapCalls;
    return 0;
  }
  int reapCalls{0};

  std::chrono::steady_clock::time_point boundNow() const override {
    return std::chrono::steady_clock::time_point(now);
  }
  // Fixtures are owned by the test user, which stands in for root here.
  uid_t boundCustodianUid() const override {
    return custodian;
  }
  uid_t custodian{::getuid()};

  SystemMaybe<std::optional<std::string>> getBoundMarker(
      const Fs::DirFd& dirfd) override {
    if (markerReadFails) {
      return SYSTEM_ERROR(EIO);
    }
    auto ino = dirfd.inode();
    if (!ino) {
      return SYSTEM_ERROR(ino.error());
    }
    auto it = markers.find(*ino);
    if (it == markers.end()) {
      return std::optional<std::string>{};
    }
    return std::optional<std::string>{it->second};
  }
  SystemMaybe<Unit> setBoundMarker(
      const Fs::DirFd& dirfd,
      const std::string& killUuid) override {
    if (markerWriteFails) {
      return SYSTEM_ERROR(ENOTSUP);
    }
    auto ino = dirfd.inode();
    if (!ino) {
      return SYSTEM_ERROR(ino.error());
    }
    if (!markers.emplace(*ino, killUuid).second) {
      return SYSTEM_ERROR(EEXIST);
    }
    return noSystemError();
  }
  SystemMaybe<std::optional<std::string>> readAdmissionRecord(
      const Fs::DirFd& dirfd) override {
    return lookup(admissions, dirfd);
  }
  SystemMaybe<std::optional<std::string>> readInvocationId(
      const Fs::DirFd& dirfd) override {
    return lookup(invocations, dirfd);
  }
  static SystemMaybe<std::optional<std::string>> lookup(
      const std::map<uint64_t, std::string>& table,
      const Fs::DirFd& dirfd) {
    auto ino = dirfd.inode();
    if (!ino) {
      return SYSTEM_ERROR(ino.error());
    }
    auto it = table.find(*ino);
    if (it == table.end()) {
      return std::optional<std::string>{};
    }
    return std::optional<std::string>{it->second};
  }
  SystemMaybe<Unit> clearBoundMarker(const Fs::DirFd& dirfd) override {
    auto ino = dirfd.inode();
    if (!ino) {
      return SYSTEM_ERROR(ino.error());
    }
    markers.erase(*ino);
    return noSystemError();
  }

  using BaseKillPlugin::KillCgroupStats;
  using BaseKillPlugin::tryToKillCgroup;

  std::chrono::steady_clock::duration now{seconds(1000)};
  std::map<uint64_t, std::string> markers;
  std::map<uint64_t, std::string> admissions;
  std::map<uint64_t, std::string> invocations;
  bool markerReadFails{false};
  bool markerWriteFails{false};
  std::vector<int> signalledPids;

  // Bound scope listing faults, applied to the entries the real readdir
  // returns. Removal is real (unlinkat), so the following fstatat really
  // fails with ENOENT.
  struct ::dirent* boundReadDirEntry(DIR* dir) const override {
    struct ::dirent* ent = ::readdir(dir);
    if (ent == nullptr) {
      return ent;
    }
    const std::string name = ent->d_name;
    ++listedEntries;
    if (listFailsAt && name == *listFailsAt) {
      errno = listErrno;
      return nullptr;
    }
    if (unknownType.contains(name) || name.starts_with(vanishPrefix)) {
      ent->d_type = DT_UNKNOWN;
    }
    if (vanishOnce.contains(name)) {
      vanishOnce.erase(name);
      struct ::stat buf;
      const bool isDir =
          ::fstatat(::dirfd(dir), name.c_str(), &buf, AT_SYMLINK_NOFOLLOW) ==
              0 &&
          S_ISDIR(buf.st_mode);
      EXPECT_EQ(::unlinkat(::dirfd(dir), name.c_str(), isDir ? AT_REMOVEDIR : 0), 0)
          << name;
      ++vanished;
    }
    // A fresh matching entry replaces each one that vanishes, forever
    if (!vanishPrefix.empty() && name.starts_with(vanishPrefix)) {
      EXPECT_EQ(::unlinkat(::dirfd(dir), name.c_str(), AT_REMOVEDIR), 0);
      const std::string next =
          vanishPrefix + std::to_string(++vanished) + ".service";
      EXPECT_EQ(::mkdirat(::dirfd(dir), next.c_str(), 0755), 0);
    }
    return ent;
  }
  mutable std::optional<std::string> listFailsAt;
  mutable int listErrno{ENOENT};
  mutable std::unordered_set<std::string> unknownType;
  mutable std::unordered_set<std::string> vanishOnce;
  mutable std::string vanishPrefix;
  mutable int vanished{0};
  mutable int listedEntries{0};
  static constexpr int kListAttempts = BaseKillPlugin::kBoundListAttempts;
};

using BoundKillMemoryGrowth = KillMemoryGrowth<BoundKillMock>;

} // namespace Oomd

namespace {
using F = Fixture;

// Control files of a populated workload cgroup
std::unordered_map<std::string, F::DirEntry> cgroupFiles(
    bool populated,
    std::unordered_map<std::string, F::DirEntry> extra = {}) {
  extra.insert(F::makeFile("cgroup.controllers", "memory io pids\n"));
  extra.insert(F::makeFile("cgroup.procs", "4242\n4243\n"));
  extra.insert(
      F::makeFile(
          "cgroup.events",
          populated ? "populated 1\nfrozen 0\n" : "populated 0\nfrozen 0\n"));
  extra.insert(F::makeFile("cgroup.freeze", "0\n"));
  extra.insert(F::makeFile("cgroup.kill", ""));
  extra.insert(F::makeFile("pids.current", "2\n"));
  extra.insert(F::makeFile("memory.stat", "anon 1048576\nfile 0\npgscan 0\n"));
  extra.insert(F::makeFile("memory.current", "1048576\n"));
  extra.insert(F::makeFile("memory.min", "0\n"));
  extra.insert(F::makeFile("memory.low", "0\n"));
  return extra;
}

F::DirEntryPair workload(
    const std::string& name,
    std::unordered_map<std::string, F::DirEntry> extra = {}) {
  return F::makeDir(name, cgroupFiles(true, std::move(extra)));
}

uint64_t inodeOf(const std::string& path) {
  struct ::stat buf;
  EXPECT_EQ(::stat(path.c_str(), &buf), 0) << path;
  return buf.st_ino;
}

constexpr auto kInvocation = "0123456789abcdef0123456789abcdef";
// A Nix store hash naming the root policy file
constexpr auto kPolicy = "0c5b8vw40dy178xlpddw65q9gf1h2186";
constexpr auto kIoGroup = "host io full avg10 above 90 for 60s";
constexpr auto kMemoryGroup = "host memory full avg10 above 80 for 30s";

std::string readFile(const std::string& path) {
  std::ifstream in(path);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void writeFile(const std::string& path, const std::string& content) {
  std::ofstream out(path, std::ios::trunc);
  out << content;
}
} // namespace

class BoundKillTest : public ::testing::Test {
 protected:
  using CgroupData = TestHelper::CgroupData;

  void SetUp() override {
    tempdir_ = F::mkdtempChecked();
  }
  void TearDown() override {
    F::rmrChecked(tempdir_);
  }

  std::string slice() const {
    return tempdir_ + "/relief.slice";
  }

  void materialize(std::unordered_map<std::string, F::DirEntry> workloads) {
    F::materialize(
        F::makeDir(
            tempdir_,
            {F::makeDir(
                "relief.slice", cgroupFiles(true, std::move(workloads)))}));
  }

  // A bound plugin, past its startup interval, with the given workloads
  // admitted by their (test) owner.
  std::shared_ptr<BoundKillMemoryGrowth> makePlugin(
      const std::vector<std::string>& admitted,
      Engine::PluginArgs extra = {}) {
    auto plugin = std::make_shared<BoundKillMemoryGrowth>();
    Engine::PluginArgs args{
        {"cgroup", "relief.slice/*"},
        {"bound_cgroup_kill", "true"},
        {"bound_admission_xattr", "trusted.emergency_relief"},
        {"post_action_delay", "15"}};
    for (auto& [k, v] : extra) {
      args[k] = v;
    }
    const PluginConstructionContext context(tempdir_);
    EXPECT_EQ(plugin->init(std::move(args), context), 0);
    plugin->now += seconds(15);
    for (const auto& name : admitted) {
      admit(*plugin, name);
    }
    return plugin;
  }

  std::string admission(
      const std::string& name,
      std::optional<uint64_t> cgroupId = std::nullopt,
      std::optional<uid_t> uid = std::nullopt,
      const std::string& classAndProfile =
          "class=general profile=fixture-alloc") {
    return "v2 cgroup_id=" +
        std::to_string(cgroupId.value_or(inodeOf(slice() + "/" + name))) +
        " uid=" + std::to_string(uid.value_or(::getuid())) +
        " invocation=" + kInvocation + " owner=board-active/t_test " +
        classAndProfile + " policy=" + kPolicy;
  }
  // As the launcher's root step does: the record names the manager's
  // invocation of the unit.
  void admit(BoundKillMock& plugin, const std::string& name) {
    plugin.admissions[inodeOf(slice() + "/" + name)] = admission(name);
    plugin.invocations[inodeOf(slice() + "/" + name)] = kInvocation;
  }
  // As the root step does for a command matching a qualified profile
  void admitProducer(BoundKillMock& plugin, const std::string& name) {
    plugin.admissions[inodeOf(slice() + "/" + name)] = admission(
        name,
        std::nullopt,
        std::nullopt,
        "class=io-producer profile=fixture-writer");
    plugin.invocations[inodeOf(slice() + "/" + name)] = kInvocation;
  }

  // Starts a new interval: drop cached data and set memory usage
  void tick(const std::map<std::string, int64_t>& usage) {
    ctx_.refresh();
    for (const auto& [name, bytes] : usage) {
      TestHelper::setCgroupData(
          ctx_,
          CgroupPath(tempdir_, "relief.slice/" + name),
          CgroupData{.current_usage = bytes, .average_usage = bytes});
    }
  }

  // Current and average usage differ: growth matters to the ranking
  void tickGrowth(
      const std::map<std::string, std::pair<int64_t, int64_t>>& usage) {
    ctx_.refresh();
    for (const auto& [name, bytes] : usage) {
      TestHelper::setCgroupData(
          ctx_,
          CgroupPath(tempdir_, "relief.slice/" + name),
          CgroupData{
              .current_usage = bytes.first, .average_usage = bytes.second});
    }
  }

  std::string killFile(const std::string& name) const {
    return readFile(slice() + "/" + name + "/cgroup.kill");
  }
  std::string freezeFile(const std::string& name) const {
    return readFile(slice() + "/" + name + "/cgroup.freeze");
  }
  void setPopulated(const std::string& name, bool populated) {
    writeFile(
        slice() + "/" + name + "/cgroup.events",
        populated ? "populated 1\nfrozen 0\n" : "populated 0\nfrozen 0\n");
  }
  void setCharged(const std::string& name, int64_t bytes) {
    writeFile(
        slice() + "/" + name + "/memory.current", std::to_string(bytes) + "\n");
  }
  // The kernel's state after every task exited and the charge was released
  void setEmptyReleased(const std::string& name) {
    setPopulated(name, false);
    setCharged(name, 0);
  }

  std::string tempdir_;
  OomdContext ctx_;
};

TEST(BoundKillTreeTest, UnitNames) {
  EXPECT_TRUE(BoundKill::isUnitCgroupName("job.service"));
  EXPECT_TRUE(BoundKill::isUnitCgroupName("user@1000.service"));
  EXPECT_TRUE(BoundKill::isUnitCgroupName("app.slice"));
  EXPECT_FALSE(BoundKill::isUnitCgroupName("worker-1"));
  EXPECT_FALSE(BoundKill::isUnitCgroupName(".service"));
  EXPECT_FALSE(BoundKill::isUnitCgroupName("scope"));
}

TEST_F(BoundKillTest, TreeVerdicts) {
  F::materialize(
      F::makeDir(
          tempdir_,
          {F::makeDir(
               "ok.service",
               {F::makeDir("a", {F::makeDir("b")}), F::makeDir("c")}),
           F::makeDir("plain"),
           F::makeDir("job.scope"),
           F::makeDir(
               "mixed.service", {F::makeDir("a", {F::makeDir("x.slice")})}),
           F::makeDir("deep.service")}));
  // A chain deeper than the walk bound
  std::string deep = tempdir_ + "/deep.service";
  for (size_t i = 0; i <= BoundKill::kMaxTreeDepth; ++i) {
    deep += "/d";
    ASSERT_EQ(::mkdir(deep.c_str(), 0755), 0);
  }

  auto inspect = [&](const std::string& name) {
    auto fd = Fs::DirFd::open(tempdir_ + "/" + name);
    EXPECT_TRUE(fd);
    return BoundKill::inspectTree(*fd, name);
  };
  auto ok = inspect("ok.service");
  EXPECT_EQ(ok.verdict, BoundKill::TreeVerdict::ELIGIBLE);
  EXPECT_EQ(ok.cgroupCount, 4);
  EXPECT_EQ(ok.rootOwner, ::getuid());
  EXPECT_EQ(inspect("plain").verdict, BoundKill::TreeVerdict::UNTYPED_ROOT);
  // A scope's processes were started by its client, not the manager, so no
  // unit sandbox applies to them.
  EXPECT_EQ(inspect("job.scope").verdict, BoundKill::TreeVerdict::UNTYPED_ROOT);
  auto mixed = inspect("mixed.service");
  EXPECT_EQ(mixed.verdict, BoundKill::TreeVerdict::NESTED_UNIT);
  EXPECT_EQ(mixed.detail, "mixed.service/a/x.slice");
  EXPECT_EQ(inspect("deep.service").verdict, BoundKill::TreeVerdict::TOO_LARGE);
}

TEST_F(BoundKillTest, ForeignOwnerDescendantIsRefused) {
  if (::geteuid() != 0) {
    GTEST_SKIP() << "chown to another owner needs root; "
                    "covered by the NixOS VM test";
  }
  F::materialize(
      F::makeDir(tempdir_, {F::makeDir("job.service", {F::makeDir("child")})}));
  ASSERT_EQ(
      ::chown((tempdir_ + "/job.service/child").c_str(), 65534, 65534), 0);
  auto fd = Fs::DirFd::open(tempdir_ + "/job.service");
  ASSERT_TRUE(fd);
  auto report = BoundKill::inspectTree(*fd, "job.service");
  EXPECT_EQ(report.verdict, BoundKill::TreeVerdict::FOREIGN_OWNER);
}

TEST(BoundKillAdmissionTest, Parse) {
  const std::string inv(kInvocation);
  const std::string pol(kPolicy);
  const std::string tail = " policy=" + pol;
  auto ok = BoundKill::parseAdmission(
      "v2 cgroup_id=42 uid=1000 invocation=" + inv +
      " owner=card/t_1 class=general" + tail + " profile=fixture-alloc");
  ASSERT_TRUE(ok);
  EXPECT_EQ(ok->cgroupId, 42);
  EXPECT_EQ(ok->uid, 1000);
  EXPECT_EQ(ok->invocation, inv);
  EXPECT_EQ(ok->owner, "card/t_1");
  EXPECT_EQ(ok->workClass, BoundKill::WorkClass::GENERAL);
  EXPECT_EQ(ok->policy, pol);
  EXPECT_EQ(ok->profile, "fixture-alloc");
  auto producer = BoundKill::parseAdmission(
      "v2 profile=fixture-writer class=io-producer owner=o invocation=" + inv +
      " uid=0 cgroup_id=7" + tail);
  ASSERT_TRUE(producer);
  EXPECT_EQ(producer->workClass, BoundKill::WorkClass::IO_PRODUCER);
  EXPECT_EQ(producer->profile, "fixture-writer");
  // The owner is opaque text: a class written into it is not a class.
  auto injected = BoundKill::parseAdmission(
      "v2 cgroup_id=42 uid=1000 invocation=" + inv +
      " owner=class=io-producer class=general" + tail +
      " profile=fixture-alloc");
  ASSERT_TRUE(injected);
  EXPECT_EQ(injected->workClass, BoundKill::WorkClass::GENERAL);
  EXPECT_EQ(injected->owner, "class=io-producer");

  const std::string base = "cgroup_id=42 uid=1000 invocation=" + inv +
      " owner=o class=general" + tail + " profile=p";
  for (const std::string& bad : std::vector<std::string>{
           "",
           base,
           "v1 " + base,
           "v3 " + base,
           // The previous format, without class, policy or profile
           "v1 cgroup_id=42 uid=1000 invocation=" + inv + " owner=o",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv + " owner=o",
           "v2 uid=1000 invocation=" + inv + " owner=o class=general" + tail +
               " profile=p",
           "v2 cgroup_id=42 invocation=" + inv + " owner=o class=general" +
               tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 owner=o class=general" + tail +
               " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " class=general" + tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv + " owner=o" + tail +
               " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general" + tail,
           "v2 cgroup_id=0 uid=1000 invocation=" + inv +
               " owner=o class=general" + tail + " profile=p",
           "v2 cgroup_id=-1 uid=1000 invocation=" + inv +
               " owner=o class=general" + tail + " profile=p",
           "v2 cgroup_id=42x uid=1000 invocation=" + inv +
               " owner=o class=general" + tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=abc owner=o class=general" +
               tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" +
               std::string("0123456789ABCDEF0123456789ABCDEF") +
               " owner=o class=general" + tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner= class=general" + tail + " profile=p",
           "v2 " + base + " extra=1",
           "v2 cgroup_id=43 " + base,
           "v2 cgroup_id=42\n uid=1000 invocation=" + inv +
               " owner=o class=general" + tail + " profile=p",
           // Unknown, misspelt or empty class
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=io" + tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=IO-PRODUCER" + tail + " profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=" + tail + " profile=p",
           // Duplicated class
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general class=io-producer" + tail +
               " profile=p",
           // A policy that is not a store hash
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general policy=etc profile=p",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general policy=" + pol.substr(1) + "e" +
               " profile=p",
           // A profile name is required for every class
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=io-producer" + tail + " profile=-",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=general" + tail + " profile=-",
           "v2 cgroup_id=42 uid=1000 invocation=" + inv +
               " owner=o class=io-producer" + tail + " profile=Bad_Name",
       }) {
    EXPECT_FALSE(BoundKill::parseAdmission(bad)) << bad;
  }

  // Every admission the formatter writes parses back to itself.
  for (const auto& admission : std::vector<BoundKill::Admission>{
           *ok, *producer, *injected}) {
    auto again =
        BoundKill::parseAdmission(BoundKill::formatAdmission(admission));
    ASSERT_TRUE(again);
    EXPECT_EQ(
        BoundKill::formatAdmission(*again),
        BoundKill::formatAdmission(admission));
  }
}

TEST_F(BoundKillTest, InitRejectsUnsafeCombinations) {
  const PluginConstructionContext context(tempdir_);
  auto initWith = [&](Engine::PluginArgs extra) {
    BoundKillMemoryGrowth plugin;
    Engine::PluginArgs args{
        {"cgroup", "relief.slice/*"},
        {"bound_cgroup_kill", "true"},
        {"bound_admission_xattr", "trusted.emergency_relief"}};
    for (auto& [k, v] : extra) {
      args[k] = v;
    }
    return plugin.init(std::move(args), context);
  };
  EXPECT_EQ(initWith({}), 0);
  EXPECT_NE(initWith({{"kernelkill", "true"}}), 0);
  EXPECT_NE(initWith({{"recursive", "true"}}), 0);
  EXPECT_NE(initWith({{"always_continue", "true"}}), 0);
  EXPECT_NE(initWith({{"post_action_delay", "5"}}), 0);
  EXPECT_EQ(initWith({{"post_action_delay", "15"}}), 0);
  EXPECT_NE(initWith({{"bound_owner_uids", ""}}), 0);
  EXPECT_NE(initWith({{"bound_admission_xattr", ""}}), 0);
  EXPECT_NE(initWith({{"bound_admission_xattr", "security.x"}}), 0);
  // A user.* record can be written by the workload's own uid.
  EXPECT_NE(initWith({{"bound_admission_xattr", "user.emergency_relief"}}), 0);
  EXPECT_NE(initWith({{"bound_admission_xattr", "trusted."}}), 0);
  EXPECT_NE(initWith({{"dry_detectorgroups", ""}}), 0);
  EXPECT_EQ(initWith({{"dry_detectorgroups", "io group,other"}}), 0);
  // Class mapping: <detector group>:io-producer only, strictly
  EXPECT_EQ(
      initWith(
          {{"bound_detectorgroup_classes",
            std::string(kIoGroup) + ":io-producer"}}),
      0);
  for (const std::string& bad : std::vector<std::string>{
           "",
           kIoGroup,
           ":io-producer",
           std::string(kIoGroup) + ":",
           std::string(kIoGroup) + ":general",
           std::string(kIoGroup) + ":io",
           std::string(kIoGroup) + ":io-producer:x",
           std::string(kIoGroup) + ":io-producer," + kIoGroup +
               ":io-producer",
       }) {
    EXPECT_NE(initWith({{"bound_detectorgroup_classes", bad}}), 0) << bad;
  }

  for (const auto& [arg, value] :
       std::vector<std::pair<std::string, std::string>>{
           {"bound_owner_uids", "1000"},
           {"bound_admission_xattr", "trusted.emergency_relief"},
           {"bound_detectorgroup_classes",
            std::string(kIoGroup) + ":io-producer"}}) {
    BoundKillMemoryGrowth unbound;
    EXPECT_NE(
        unbound.init({{"cgroup", "relief.slice/*"}, {arg, value}}, context), 0)
        << arg;
  }
}

TEST_F(BoundKillTest, KillsWorstWholeTreeWithoutFreezeOrPidSignals) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});

  tick({{"big.service", 600}, {"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  EXPECT_EQ(killFile("big.service"), "1");
  EXPECT_EQ(killFile("small.service"), "");
  EXPECT_EQ(freezeFile("big.service"), "0\n");
  EXPECT_THAT(plugin->signalledPids, IsEmpty());
  // reap_memory defaults on, but bound mode never opens numeric PIDs.
  EXPECT_EQ(plugin->reapCalls, 0);
  EXPECT_EQ(plugin->markers.size(), 1);
}

TEST_F(BoundKillTest, ExcludesIneligibleTreesAndTakesNextWorst) {
  materialize(
      {workload(
           "mixed.service",
           {F::makeDir("user@1000.service", cgroupFiles(true))}),
       workload("plain-job"),
       workload("small.service")});
  auto plugin = makePlugin({"mixed.service", "plain-job", "small.service"});

  tick({{"mixed.service", 900}, {"plain-job", 800}, {"small.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("mixed.service"), "");
  EXPECT_EQ(killFile("plain-job"), "");
  EXPECT_EQ(killFile("small.service"), "1");
}

TEST_F(BoundKillTest, NoSafeTargetMeansNoAction) {
  materialize(
      {workload(
           "mixed.service", {F::makeDir("inner.service", cgroupFiles(true))}),
       workload("plain-job"),
       workload("unadmitted.service")});
  auto plugin = makePlugin({"mixed.service", "plain-job"});

  tick(
      {{"mixed.service", 900},
       {"plain-job", 800},
       {"unadmitted.service", 700}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("mixed.service"), "");
  EXPECT_EQ(killFile("plain-job"), "");
  EXPECT_EQ(killFile("unadmitted.service"), "");
  EXPECT_THAT(plugin->markers, IsEmpty());
}

TEST_F(BoundKillTest, AdmissionMustBindThisObjectOwnerAndInvocation) {
  materialize(
      {workload("ok.service"),
       workload("other-object.service"),
       workload("other-uid.service"),
       workload("malformed.service"),
       workload("invocation.service")});
  auto plugin = makePlugin(
      {"ok.service"}, {{"bound_owner_uids", std::to_string(::getuid())}});
  auto ino = [&](const std::string& n) { return inodeOf(slice() + "/" + n); };
  // An admission copied from, or left over by, another cgroup object
  plugin->admissions[ino("other-object.service")] =
      admission("other-object.service", ino("ok.service"));
  // A task uid outside bound_owner_uids
  plugin->admissions[ino("other-uid.service")] =
      admission("other-uid.service", std::nullopt, ::getuid() + 1);
  plugin->admissions[ino("malformed.service")] = "v2 cgroup_id=1";
  for (const auto& n :
       {"other-object.service", "other-uid.service", "malformed.service"}) {
    plugin->invocations[ino(n)] = kInvocation;
  }
  // systemd reports a different invocation than the one admitted
  admit(*plugin, "invocation.service");
  plugin->invocations[ino("invocation.service")] =
      "ffffffffffffffffffffffffffffffff";
  // The same invocation as admitted is accepted
  plugin->invocations[ino("ok.service")] = kInvocation;

  tick(
      {{"other-object.service", 900},
       {"other-uid.service", 800},
       {"malformed.service", 700},
       {"invocation.service", 600},
       {"ok.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  for (const auto& n :
       {"other-object.service",
        "other-uid.service",
        "malformed.service",
        "invocation.service"}) {
    EXPECT_EQ(killFile(n), "") << n;
  }
  EXPECT_EQ(killFile("ok.service"), "1");
}

TEST_F(BoundKillTest, OwnerAllowlist) {
  materialize({workload("job.service")});
  auto other = makePlugin(
      {"job.service"}, {{"bound_owner_uids", std::to_string(::getuid() + 1)}});
  tick({{"job.service", 500}});
  EXPECT_EQ(other->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("job.service"), "");

  auto self = makePlugin(
      {"job.service"}, {{"bound_owner_uids", std::to_string(::getuid())}});
  tick({{"job.service", 500}});
  EXPECT_EQ(self->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "1");
}

TEST_F(BoundKillTest, NothingDuringStartupInterval) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  // As if oomd had just (re)started: a previous process's kill may still be
  // under observation.
  plugin->now -= seconds(15);
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  plugin->now += seconds(14);
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("job.service"), "");
  plugin->now += seconds(1);
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "1");
}

TEST_F(BoundKillTest, OneVictimThenObserveUntilDispositionKnown) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  const auto t0 = plugin->now;

  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  ASSERT_EQ(killFile("big.service"), "1");

  // Still populated (for example a task in uninterruptible sleep): even with
  // the detectors still firing, no second victim and no repeated kill.
  for (int s : {5, 15, 30, 120}) {
    plugin->now = t0 + seconds(s);
    tick({{"big.service", 600}, {"small.service", 200}});
    plugin->prerun(ctx_);
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE) << s;
    EXPECT_EQ(killFile("small.service"), "") << s;
    EXPECT_EQ(killFile("big.service"), "1") << s;
  }

  // Tasks gone and nothing charged: a fresh, still-qualifying reassessment
  // may take the next tree.
  setEmptyReleased("big.service");
  plugin->now = t0 + seconds(125);
  tick({{"big.service", 0}, {"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
  EXPECT_THAT(plugin->signalledPids, IsEmpty());
}

TEST_F(BoundKillTest, EmptyTreeStillChargedIsNotRelief) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  const auto t0 = plugin->now;

  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  // Every task exited, but the tree still holds its charge.
  setPopulated("big.service", false);
  for (int s : {20, 40, 300}) {
    plugin->now = t0 + seconds(s);
    tick({{"small.service", 200}});
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE) << s;
    EXPECT_EQ(killFile("small.service"), "") << s;
  }
  setCharged("big.service", 0);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
}

TEST_F(BoundKillTest, QuickRemovalStillWaitsMinimumObservation) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  const auto t0 = plugin->now;

  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  F::rmrChecked(slice() + "/big.service");
  plugin->now = t0 + seconds(5);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");

  plugin->now = t0 + seconds(15);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
}

TEST_F(BoundKillTest, RenamedKilledTreeIsStillObserved) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  const auto t0 = plugin->now;

  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  // The killed object moves away, still populated, and a new object takes
  // its path. The path no longer names it, but it is not gone.
  ASSERT_EQ(
      ::rename(
          (slice() + "/big.service").c_str(),
          (tempdir_ + "/elsewhere.service").c_str()),
      0);
  F::materialize(F::makeDir(slice(), {workload("big.service")}));
  plugin->now = t0 + seconds(60);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");
  EXPECT_EQ(killFile("big.service"), "");

  // Now also unreadable, for a reason other than removal: the path names
  // another object, yet the killed one is not shown gone.
  const std::string events = tempdir_ + "/elsewhere.service/cgroup.events";
  ASSERT_EQ(::unlink(events.c_str()), 0);
  ASSERT_EQ(::mkdir(events.c_str(), 0755), 0);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");
}

TEST_F(BoundKillTest, UnreadableDispositionIsUnknownNotGone) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  const auto t0 = plugin->now;

  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  // cgroup.events vanishes while the path still names the killed object.
  ASSERT_EQ(::unlink((slice() + "/big.service/cgroup.events").c_str()), 0);
  plugin->now = t0 + seconds(60);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");

  // Unreadable for another reason (not a removal): still unknown.
  ASSERT_EQ(::rmdir((slice() + "/big.service/cgroup.events").c_str()), -1);
  ASSERT_EQ(::mkdir((slice() + "/big.service/cgroup.events").c_str(), 0755), 0);
  tick({{"small.service", 200}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");
}

TEST_F(BoundKillTest, MarkerSurvivesRestartAndBlocksUntilSettled) {
  materialize({workload("big.service"), workload("small.service")});
  auto first = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(first->run(ctx_), Engine::PluginRet::STOP);

  // A new oomd process has no in-memory record, only the persisted marker.
  auto restarted = makePlugin({"big.service", "small.service"});
  restarted->markers = first->markers;
  tick({{"big.service", 600}, {"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");

  // Empty but still charged: not settled.
  setPopulated("big.service", false);
  tick({{"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");

  setCharged("big.service", 0);
  tick({{"big.service", 0}, {"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
  // The marked tree itself is never selected again.
  EXPECT_EQ(killFile("big.service"), "1");
}

// A fresh oomd that cannot open a tree an earlier oomd killed, still
// populated and marked: context construction drops that tree, but it must
// still block every new victim, past the startup interval, until it is seen
// settled.
TEST_F(BoundKillTest, UnopenableMarkedTreeBlocksAfterRestart) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root opens a mode-0 directory";
  }
  materialize({workload("big.service"), workload("small.service")});
  auto first = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(first->run(ctx_), Engine::PluginRet::STOP);
  ASSERT_EQ(killFile("big.service"), "1");

  auto restarted = makePlugin({"big.service", "small.service"});
  restarted->markers = first->markers;
  const auto big = slice() + "/big.service";
  ASSERT_EQ(::chmod(big.c_str(), 0), 0);
  {
    OOMD_SCOPE_EXIT {
      ::chmod(big.c_str(), 0755);
    };
    tick({{"small.service", 200}});
    EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
    restarted->now += seconds(60);
    tick({{"small.service", 200}});
    EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  }
  EXPECT_EQ(killFile("small.service"), "");

  // Readable again but still populated: its marker blocks.
  tick({{"big.service", 600}, {"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");

  setEmptyReleased("big.service");
  tick({{"big.service", 0}, {"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
}

// Removal is proven by absence: a removed marked tree releases selection.
TEST_F(BoundKillTest, RemovedMarkedTreeReleasesAfterRestart) {
  materialize({workload("big.service"), workload("small.service")});
  auto first = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(first->run(ctx_), Engine::PluginRet::STOP);

  auto restarted = makePlugin({"big.service", "small.service"});
  restarted->markers = first->markers;
  F::rmrChecked(slice() + "/big.service");
  tick({{"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("small.service"), "1");
}

// Whether an unopenable tree carries a marker cannot be read, so it is
// unknown even when no kill is remembered.
TEST_F(BoundKillTest, UnopenableTreeInScopeIsUnknown) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root opens a mode-0 directory";
  }
  materialize({workload("job.service"), workload("other.service")});
  auto plugin = makePlugin({"job.service", "other.service"});
  const auto other = slice() + "/other.service";
  ASSERT_EQ(::chmod(other.c_str(), 0), 0);
  {
    OOMD_SCOPE_EXIT {
      ::chmod(other.c_str(), 0755);
    };
    tick({{"job.service", 500}});
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  }
  EXPECT_EQ(killFile("job.service"), "");
  tick({{"job.service", 500}, {"other.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "1");
}

// A scope that cannot be listed is not an empty scope.
TEST_F(BoundKillTest, UnlistableScopeSelectsNothing) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root lists a mode-0300 directory";
  }
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  ASSERT_EQ(::chmod(slice().c_str(), 0300), 0);
  {
    OOMD_SCOPE_EXIT {
      ::chmod(slice().c_str(), 0755);
    };
    tick({{"job.service", 500}});
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  }
  EXPECT_EQ(killFile("job.service"), "");
}

// An unrelated scope entry that vanishes while the
// scope is listed (real unlink, then the real lookup fails with ENOENT) is not
// removal of the scope. The unopenable marked tree must still block.
TEST_F(BoundKillTest, VanishingChildDoesNotHideUnopenableMarkedTree) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root opens a mode-0 directory";
  }
  materialize({workload("big.service"), workload("small.service")});
  auto first = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(first->run(ctx_), Engine::PluginRet::STOP);

  auto restarted = makePlugin({"big.service", "small.service"});
  restarted->markers = first->markers;
  restarted->unknownType = {"pids.current"};
  restarted->vanishOnce = {"pids.current"};
  restarted->now += seconds(60);
  const auto big = slice() + "/big.service";
  ASSERT_EQ(::chmod(big.c_str(), 0), 0);
  {
    OOMD_SCOPE_EXIT {
      ::chmod(big.c_str(), 0755);
    };
    tick({{"small.service", 200}});
    EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  }
  EXPECT_EQ(restarted->vanished, 1);
  EXPECT_NE(::access((slice() + "/pids.current").c_str(), F_OK), 0);
  EXPECT_EQ(killFile("small.service"), "");
}

// A matching entry that vanished during a pass makes that pass incomplete;
// the scope is listed again and selection proceeds on a clean pass.
TEST_F(BoundKillTest, VanishedMatchingEntryIsRelisted) {
  materialize(
      {workload("job.service"), F::makeDir("transient.service", {})});
  auto plugin = makePlugin({"job.service"});
  plugin->unknownType = {"transient.service"};
  plugin->vanishOnce = {"transient.service"};
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(plugin->vanished, 1);
  EXPECT_EQ(killFile("job.service"), "1");
}

// A scope whose matching entries never stop vanishing is never complete.
TEST_F(BoundKillTest, PersistentlyVanishingEntriesBlock) {
  materialize({workload("job.service"), F::makeDir("gone0.service", {})});
  auto plugin = makePlugin({"job.service"});
  plugin->vanishPrefix = "gone";
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(plugin->vanished, BoundKillMock::kListAttempts);
  EXPECT_EQ(killFile("job.service"), "");
}

// A read error in the middle of listing an existing scope, ENOENT included,
// leaves the scope unknown; it does not show the scope removed.
TEST_F(BoundKillTest, ListingErrorMidScopeBlocks) {
  for (int err : {ENOENT, EIO}) {
    materialize({workload("job.service"), workload("other.service")});
    auto plugin = makePlugin({"job.service", "other.service"});
    plugin->listFailsAt = "other.service";
    plugin->listErrno = err;
    tick({{"job.service", 500}, {"other.service", 100}});
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE) << err;
    EXPECT_EQ(killFile("job.service"), "") << err;
    EXPECT_EQ(killFile("other.service"), "") << err;
    F::rmrChecked(slice());
  }
}

// A matching entry of unknown type is looked up: a marked, populated tree
// behind DT_UNKNOWN still blocks.
TEST_F(BoundKillTest, UnknownTypeEntryIsInspected) {
  materialize({workload("big.service"), workload("small.service")});
  auto first = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(first->run(ctx_), Engine::PluginRet::STOP);
  auto restarted = makePlugin({"big.service", "small.service"});
  restarted->markers = first->markers;
  restarted->unknownType = {"big.service", "small.service"};
  tick({{"big.service", 600}, {"small.service", 200}});
  EXPECT_EQ(restarted->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("small.service"), "");
}

// Genuine absence of a pattern's parent, shown by opening it, releases: the
// other pattern's eligible tree is selected.
TEST_F(BoundKillTest, AbsentParentOfAnotherPatternIsEmpty) {
  materialize({workload("job.service")});
  auto plugin =
      makePlugin({"job.service"}, {{"cgroup", "relief.slice/*,absent.slice/*"}});
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "1");
}

TEST_F(BoundKillTest, RulesetCgroupScopeIsRefused) {
  auto plugin = std::make_shared<BoundKillMemoryGrowth>();
  Engine::PluginArgs args{
      {"cgroup", "relief.slice/*"},
      {"ruleset_cgroup", "*"},
      {"bound_cgroup_kill", "true"},
      {"bound_admission_xattr", "trusted.emergency_relief"},
      {"post_action_delay", "15"}};
  const PluginConstructionContext context(tempdir_);
  EXPECT_EQ(plugin->init(std::move(args), context), 1);
}

TEST_F(BoundKillTest, UnreadableMarkerBlocksSelection) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  plugin->markerReadFails = true;
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("job.service"), "");
}

TEST_F(BoundKillTest, UnrecordableKillIsRefused) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  plugin->markerWriteFails = true;
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("job.service"), "");
}

TEST_F(BoundKillTest, FailedKillWriteWithdrawsMarker) {
  materialize({workload("job.service")});
  ASSERT_EQ(::unlink((slice() + "/job.service/cgroup.kill").c_str()), 0);
  auto plugin = makePlugin({"job.service"});
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_THAT(plugin->markers, IsEmpty());
  EXPECT_THAT(plugin->signalledPids, IsEmpty());
}

TEST_F(BoundKillTest, StaleDescriptorCannotReachReplacement) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  tick({{"job.service", 500}});
  auto selected =
      ctx_.addToCacheAndGet(CgroupPath(tempdir_, "relief.slice/job.service"));
  ASSERT_TRUE(selected);

  // The selected object goes away and a new, admitted one appears at the
  // same path.
  F::rmrChecked(slice() + "/job.service");
  F::materialize(F::makeDir(slice(), {workload("job.service")}));
  admit(*plugin, "job.service");

  BoundKillMock::KillCgroupStats stats;
  auto result =
      plugin->tryToKillCgroup(selected->get(), "uuid-stale", false, stats);
  EXPECT_FALSE(result && *result > 0);
  EXPECT_EQ(killFile("job.service"), "");
  EXPECT_THAT(plugin->signalledPids, IsEmpty());
}

TEST_F(BoundKillTest, ActuationRefusedWhilePreviousKillUnsettled) {
  materialize({workload("big.service"), workload("small.service")});
  auto plugin = makePlugin({"big.service", "small.service"});
  tick({{"big.service", 600}, {"small.service", 200}});
  ASSERT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);

  // A path that reaches actuation without the selection gate (for example a
  // resumed kill cycle) still cannot act while big.service is unsettled.
  plugin->now += seconds(60);
  tick({{"small.service", 200}});
  auto small =
      ctx_.addToCacheAndGet(CgroupPath(tempdir_, "relief.slice/small.service"));
  ASSERT_TRUE(small);
  BoundKillMock::KillCgroupStats stats;
  auto result =
      plugin->tryToKillCgroup(small->get(), "uuid-second", false, stats);
  EXPECT_FALSE(result);
  EXPECT_EQ(killFile("small.service"), "");
}

TEST_F(BoundKillTest, DryRunActsOnNothing) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"}, {{"dry", "true"}});
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "");
  EXPECT_THAT(plugin->markers, IsEmpty());
}

TEST_F(BoundKillTest, DryForUnqualifiedDetectorGroupOnly) {
  materialize({workload("job.service")});
  auto plugin = makePlugin(
      {"job.service"}, {{"dry_detectorgroups", "host io full avg10 above 90"}});

  ctx_.setActionContext({"relief", "host io full avg10 above 90", "u1"});
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "");
  EXPECT_THAT(plugin->markers, IsEmpty());

  plugin->now += seconds(15);
  ctx_.setActionContext({"relief", "host memory full avg10 above 80", "u2"});
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("job.service"), "1");
}

TEST_F(BoundKillTest, OnlyACustodianOwnedUndividedServiceIsEligible) {
  materialize(
      {workload("divided.service", {F::makeDir("child", cgroupFiles(true))}),
       workload("job.scope"),
       workload("ok.service")});
  auto plugin = makePlugin({"divided.service", "job.scope", "ok.service"});

  // Owned by another uid than the custodian: a delegated tree its tasks
  // could subdivide or enter after inspection
  plugin->custodian = ::getuid() + 1;
  tick({{"divided.service", 900}, {"job.scope", 800}, {"ok.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("ok.service"), "");

  plugin->custodian = ::getuid();
  tick({{"divided.service", 900}, {"job.scope", 800}, {"ok.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("divided.service"), "");
  EXPECT_EQ(killFile("job.scope"), "");
  EXPECT_EQ(killFile("ok.service"), "1");
}

TEST_F(BoundKillTest, ManagerInvocationIsRequired) {
  materialize({workload("job.service")});
  auto plugin = makePlugin({"job.service"});
  // The admission names an invocation, but the manager's record is absent.
  plugin->invocations.clear();
  tick({{"job.service", 500}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  EXPECT_EQ(killFile("job.service"), "");
}

TEST_F(BoundKillTest, IneligibleTreesDoNotChangeTheEligibleRanking) {
  // Eligible a (600 now, 600 average) and b (500 now, 200 average): the
  // upstream size/growth ordering over the eligible pair alone picks a.
  std::unordered_map<std::string, F::DirEntry> trees{
      workload("a.service"), workload("b.service"), workload("big.service")};
  std::map<std::string, std::pair<int64_t, int64_t>> usage{
      {"a.service", {600, 600}},
      {"b.service", {500, 200}},
      {"big.service", {10000, 10000}}};
  for (int i = 1; i <= 8; ++i) {
    const auto name = "tiny" + std::to_string(i) + ".service";
    trees.insert(workload(name));
    usage[name] = {100, 100};
  }
  materialize(std::move(trees));

  auto pair = makePlugin(
      {"a.service", "b.service"},
      {{"cgroup", "relief.slice/a.service,relief.slice/b.service"}});
  tickGrowth(usage);
  EXPECT_EQ(pair->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("a.service"), "1");
  EXPECT_EQ(killFile("b.service"), "");
  writeFile(slice() + "/a.service/cgroup.kill", "");

  // The same pair among nine unadmitted trees: still a.
  auto all = makePlugin({"a.service", "b.service"});
  tickGrowth(usage);
  EXPECT_EQ(all->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("a.service"), "1");
  EXPECT_EQ(killFile("b.service"), "");
  EXPECT_EQ(killFile("big.service"), "");
}

TEST(BoundKillAdmissionTest, Describe) {
  EXPECT_EQ(
      BoundKill::describe(
          {.cgroupId = 42,
           .uid = 1000,
           .invocation = kInvocation,
           .owner = "terminal:1000:/dev/pts/3:77",
           .workClass = BoundKill::WorkClass::IO_PRODUCER,
           .policy = kPolicy,
           .profile = "fixture-writer"}),
      std::string(
          "owner=terminal:1000:/dev/pts/3:77 cgroup_id=42 "
          "task_uid=1000 invocation=") +
          kInvocation + " class=io-producer policy=" + kPolicy +
          " profile=fixture-writer");
}

// An io firing considers only qualified producers, ranked as usual among
// themselves; a memory firing considers every admitted tree.
TEST_F(BoundKillTest, IoFiringChoosesQualifiedProducerOverLargerGeneralJob) {
  materialize(
      {workload("big-general.service"),
       workload("writer.service"),
       workload("small-writer.service")});
  auto plugin = makePlugin(
      {"big-general.service"},
      {{"bound_detectorgroup_classes",
        std::string(kIoGroup) + ":io-producer"}});
  admitProducer(*plugin, "writer.service");
  admitProducer(*plugin, "small-writer.service");

  ctx_.setActionContext({"relief", kIoGroup, "u1"});
  tick(
      {{"big-general.service", 9000},
       {"writer.service", 300},
       {"small-writer.service", 100}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("big-general.service"), "");
  EXPECT_EQ(killFile("writer.service"), "1");
  EXPECT_EQ(killFile("small-writer.service"), "");
}

TEST_F(BoundKillTest, MemoryFiringKeepsTheWholePopulationAndRanking) {
  materialize(
      {workload("big-general.service"),
       workload("writer.service"),
       workload("other.service")});
  auto plugin = makePlugin(
      {"big-general.service"},
      {{"bound_detectorgroup_classes",
        std::string(kIoGroup) + ":io-producer"}});
  admitProducer(*plugin, "writer.service");

  ctx_.setActionContext({"relief", kMemoryGroup, "u1"});
  tick({{"big-general.service", 9000}, {"writer.service", 300}});
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("big-general.service"), "1");
  EXPECT_EQ(killFile("writer.service"), "");
  writeFile(slice() + "/big-general.service/cgroup.kill", "");

  // A producer that is the largest tree is the memory victim too.
  auto again = makePlugin(
      {"other.service"},
      {{"bound_detectorgroup_classes",
        std::string(kIoGroup) + ":io-producer"}});
  admitProducer(*again, "writer.service");
  ctx_.setActionContext({"relief", kMemoryGroup, "u2"});
  tick({{"other.service", 100}, {"writer.service", 300}});
  EXPECT_EQ(again->run(ctx_), Engine::PluginRet::STOP);
  EXPECT_EQ(killFile("writer.service"), "1");
  EXPECT_EQ(killFile("other.service"), "");
}

TEST_F(BoundKillTest, IoFiringWithoutQualifiedProducerSelectsNothing) {
  materialize({workload("big-general.service"), workload("forged.service")});
  auto plugin = makePlugin(
      {"big-general.service"},
      {{"bound_detectorgroup_classes",
        std::string(kIoGroup) + ":io-producer"}});
  auto ino = inodeOf(slice() + "/forged.service");
  plugin->invocations[ino] = kInvocation;
  // Records that do not establish the class: unknown class, a producer
  // without a profile, the old format, a class written into the owner text.
  for (const std::string& record : std::vector<std::string>{
           admission(
               "forged.service",
               std::nullopt,
               std::nullopt,
               "class=io profile=fixture-writer"),
           admission(
               "forged.service",
               std::nullopt,
               std::nullopt,
               "class=io-producer profile=-"),
           admission(
               "forged.service",
               std::nullopt,
               std::nullopt,
               "class=general profile=fixture-alloc"),
           "v1 cgroup_id=" + std::to_string(ino) + " uid=" +
               std::to_string(::getuid()) + " invocation=" + kInvocation +
               " owner=o",
           "v2 cgroup_id=" + std::to_string(ino) + " uid=" +
               std::to_string(::getuid()) + " invocation=" + kInvocation +
               " owner=class=io-producer class=general policy=" + kPolicy +
               " profile=fixture-alloc",
       }) {
    plugin->admissions[ino] = record;
    ctx_.setActionContext({"relief", kIoGroup, "u1"});
    tick({{"big-general.service", 9000}, {"forged.service", 300}});
    EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE) << record;
    EXPECT_EQ(killFile("big-general.service"), "") << record;
    EXPECT_EQ(killFile("forged.service"), "") << record;
    EXPECT_THAT(plugin->markers, IsEmpty()) << record;
  }
}

TEST_F(BoundKillTest, ClassIsRecheckedAtActuation) {
  materialize({workload("writer.service")});
  // Admitted, but as general work
  auto plugin = makePlugin(
      {"writer.service"},
      {{"bound_detectorgroup_classes",
        std::string(kIoGroup) + ":io-producer"}});
  ctx_.setActionContext({"relief", kIoGroup, "u1"});
  tick({{"writer.service", 300}});
  // The io firing finds no producer and sets nothing in motion.
  EXPECT_EQ(plugin->run(ctx_), Engine::PluginRet::CONTINUE);
  auto writer = ctx_.addToCacheAndGet(
      CgroupPath(tempdir_, "relief.slice/writer.service"));
  ASSERT_TRUE(writer);

  // Acting on the tree directly in this interval is refused at actuation.
  BoundKillMock::KillCgroupStats stats;
  auto refused =
      plugin->tryToKillCgroup(writer->get(), "uuid-general", false, stats);
  EXPECT_FALSE(refused && *refused > 0);
  EXPECT_EQ(killFile("writer.service"), "");
  EXPECT_THAT(plugin->markers, IsEmpty());

  // Control: the same tree admitted as a producer is acted on.
  admitProducer(*plugin, "writer.service");
  auto killed =
      plugin->tryToKillCgroup(writer->get(), "uuid-producer", false, stats);
  ASSERT_TRUE(killed);
  EXPECT_GT(*killed, 0);
  EXPECT_EQ(killFile("writer.service"), "1");
}
