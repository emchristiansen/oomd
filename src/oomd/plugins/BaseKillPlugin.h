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

#pragma once

#include <dirent.h>

#include <sys/types.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>
#include "oomd/CgroupContext.h"
#include "oomd/OomdContext.h"
#include "oomd/engine/BasePlugin.h"
#include "oomd/engine/PrekillHook.h"
#include "oomd/include/CgroupPath.h"
#include "oomd/plugins/BoundCgroupKill.h"
#include "oomd/util/SystemMaybe.h"

namespace Oomd {

/*
 * This abstract base class provides an overridable set of methods that
 * enables reuse of kill mechanism code. All plugins that kill processes
 * need code that can traverse a cgroup directory and start killing PIDs.
 * There is no reason for every plugin to rewrite that code.
 *
 * Ideally all killing plugins should inherit from this base class.
 * If customized behavior is desired, then simply override the relevant
 * methods.
 */
class BaseKillPlugin : public Engine::BasePlugin {
 public:
  int init(
      const Engine::PluginArgs& args,
      const PluginConstructionContext& context) override;

  Engine::PluginRet run(OomdContext& ctx) override;

  /*
   * With `bound_cgroup_kill`, logs the observed disposition of the last kill
   * on every interval, whether or not a detector fires. Plugins that override
   * prerun() must call this as well.
   */
  void prerun(OomdContext& ctx) override;

  /*
   * Runs @param fn on every cgroup in cgroups_ and their descendants
   *
   * Useful when implementing prerun() to track historical stats of cgroups
   * plugin will use to rank for killing.
   * Respects `recursive` config automatically.
   */
  template <class Functor>
  void prerunOnCgroups(OomdContext& ctx, Functor&& fn) {
    // Order doesn't matter. Use DFS instead of BFS because we expect tree to be
    // shallower than wide.
    std::vector<OomdContext::ConstCgroupContextRef> unvisited;

    const auto& rootCgroups = ctx.addToCacheAndGet(cgroups_, ruleset_cgroups_);
    std::move(
        rootCgroups.begin(), rootCgroups.end(), std::back_inserter(unvisited));

    while (!unvisited.empty()) {
      const CgroupContext& cgroupCtx = unvisited.back();
      unvisited.pop_back();

      if (recursive_ && !cgroupCtx.oom_group().value_or(false)) {
        const auto& children = ctx.addChildrenToCacheAndGet(cgroupCtx);
        std::move(
            children.begin(), children.end(), std::back_inserter(unvisited));
      }

      fn(cgroupCtx);
    }
  }

  int getAndTryToKillPids(const CgroupContext& target);

 protected:
  /*
   * Required implementation point for kill plugins
   *
   * @return cgroups in the order of worthiness to kill, best target first.
   * @param cgroups is an unordered set of cgroups to rank.
   *
   * rankForKilling() will typically @return its input in a different order, but
   * doesn't strictly have to. It may eg. return a subset of its input.
   *
   * @return a vector<ConstCgroupContextRef> instead of an
   * optional<ConstCgroupContextRef> because if killing the best-choice cgroup
   * fails, we'll try to kill the next-best, and so on down the list.
   *
   * The caller, BaseKillPlugin::run, implements "recurse", "dry", and "debug"
   * config and memory.oom.group support, so rankForKilling() doesn't have to.
   * What it passes as @param cgroups is the resolved "cgroup" config, or if
   * "recursive" is set, the children of the highest-ranked cgroup from the last
   * iteration.
   */
  virtual std::vector<OomdContext::ConstCgroupContextRef> rankForKilling(
      OomdContext& ctx,
      const std::vector<OomdContext::ConstCgroupContextRef>& cgroups) = 0;

  /*
   * Override point to OLOG why plugin chose @param target to die.
   *
   * @param target is the cgroup to be killed
   * @param peers are the set of cgroups from which target was chosen. This may
   * be useful for logging eg. target's memory as a fraction of total memory
   * usage among the peer group. peers includes target. If recursive_ is set,
   * peers are often a target's siblings.
   *
   * @param peers is the same vec as was passed to rankForKilling() as @param
   * cgroups in the call when rankForKilling() returned @param target.
   * See KillMemoryGrowth for an example using siblings.
   */
  virtual void ologKillTarget(
      OomdContext& ctx,
      const CgroupContext& target,
      const std::vector<OomdContext::ConstCgroupContextRef>& peers) = 0;

  BaseKillPlugin();

  using KillUuid = std::string;

  struct KillCgroupStats {
    std::optional<int> totalDurMs{std::nullopt};
    std::optional<int> nrReaped{std::nullopt};
    std::optional<int> reapDurMs{std::nullopt};
  };

  /*
   * Kills a cgroup
   *
   * @param target is the cgroup to kill
   * @param killUuid is the name of this kill to use in logs
   * @param dry sets whether or not we should actually issue SIGKILLs
   * @returns the number of processes killed
   */
  virtual SystemMaybe<int> tryToKillCgroup(
      const CgroupContext& target,
      const KillUuid& killUuid,
      bool dry,
      KillCgroupStats& stats);

  /*
   * Sends SIGKILL to every PID in @param procs
   */
  virtual int tryToKillPids(const std::vector<int>& procs);

  virtual KillUuid generateKillUuid() const;

  /*
   * get/set methods for xattrs values. Since manipulating extended attributes
   * requires root permission, we can't use ::get/setxattr in unit tests.
   */
  virtual std::string getxattr(
      const std::string& path,
      const std::string& attr);

  virtual bool setxattr(
      const std::string& path,
      const std::string& attr,
      const std::string& val);
  /*
   * Increments the "trusted.oomd_ooms" and "user.oomd_ooms" extended attribute
   * keys on @param cgroupPath
   */
  virtual void reportKillInitiationToXattr(const std::string& cgroupPath);

  /*
   * Increments the "trusted.oomd_kill" and "user.oomd_kill" extended attribute
   * keys by @param numProcsKilled on @param cgroupPath
   */
  virtual void reportKillCompletionToXattr(
      const std::string& cgroupPath,
      int numProcsKilled);

  /*
   * Sets the "trusted.oomd_kill_uuid" and "user.oomd_kill_uuid" extended
   * attribute keys to @param killUuid on @param cgroupPath
   */
  virtual void reportKillUuidToXattr(
      const std::string& cgroupPath,
      const std::string& killUuid);

  /*
   * Override point for tests to control the clock
   */
  virtual bool pastPrekillHookTimeout(const OomdContext& ctx) const;
  virtual int dumpMemoryStat(const CgroupContext& target);

  // Call process_mrelease for a given pid.
  // Returns true if the process was successfully reaped.
  virtual bool reapProcess(pid_t pid);

  // Call process_mrelease for all pids in cgroup and its descendants.
  // Returns the number of processes reaped
  virtual int reapCgroupRecursively(const CgroupContext& target);

  /*
   * `bound_cgroup_kill` override points, for tests to control the clock and
   * to stand in for trusted xattrs, which need root.
   */
  virtual std::chrono::steady_clock::time_point boundNow() const;
  // The uid that must own an eligible tree's cgroup: root
  virtual uid_t boundCustodianUid() const;
  // nullopt when the tree carries no bound-kill marker
  virtual SystemMaybe<std::optional<std::string>> getBoundMarker(
      const Fs::DirFd& dirfd);
  // Must fail if the marker already exists
  virtual SystemMaybe<Unit> setBoundMarker(
      const Fs::DirFd& dirfd,
      const std::string& killUuid);
  virtual SystemMaybe<Unit> clearBoundMarker(const Fs::DirFd& dirfd);
  // The configured admission xattr; nullopt when absent
  virtual SystemMaybe<std::optional<std::string>> readAdmissionRecord(
      const Fs::DirFd& dirfd);
  // systemd's invocation id xattr (trusted, else user); nullopt when absent
  virtual SystemMaybe<std::optional<std::string>> readInvocationId(
      const Fs::DirFd& dirfd);
  // One entry of the bound scope listing (readdir); for tests to inject
  // listing errors and entries that vanish while being listed.
  virtual struct ::dirent* boundReadDirEntry(DIR* dir) const;
  // A listing whose matching entries keep vanishing is retried this often
  static constexpr int kBoundListAttempts{3};

  // A killed tree is observed at least this long before another victim
  static constexpr std::chrono::seconds kBoundMinObservation{15};
  // A killed tree still populated after this long is reported unresolved
  static constexpr std::chrono::seconds kBoundUnresolvedReport{30};

 private:
  enum class KillResult {
    SUCCESS,
    FAILED,
    DEFER,
  };
  KillResult tryToKillSomething(
      OomdContext& ctx,
      const std::vector<OomdContext::ConstCgroupContextRef>& initialCgroups);

  struct KillCandidate {
   public:
    OomdContext::ConstCgroupContextRef cgroupCtx;
    // .killRoot and .peers are for logging
    // .killRoot is for when recursive targeting is enabled. It is the ancestor
    // cgroup of .cgroupCtx that was targeted in the plugin's "cgroup" arg.
    // When recursive targeting is disabled, .killRoot == .cgroupCtx
    OomdContext::ConstCgroupContextRef killRoot;
    std::shared_ptr<std::vector<OomdContext::ConstCgroupContextRef>> peers;
  };
  KillResult resumeTryingToKillSomething(
      OomdContext& ctx,
      std::vector<KillCandidate> nextBestOptionStack,
      bool hasTriedToKillSomethingAlready);

  virtual void dumpKillInfo(
      std::optional<KillCandidate> candidate,
      const ActionContext& actionContext,
      const std::string& killUuid,
      int nrKilled,
      bool dry,
      std::optional<std::string> errorMsg,
      const KillCgroupStats& stats) const;

  /*
   * Kills cgroup and logs a structured kill message to kmsg and stderr.
   * Returns true on success.
   */
  bool tryToLogAndKillCgroup(
      const OomdContext& ctx,
      const KillCandidate& candidate);

  // SerializedKillCandidates may be held across intervals because unlike
  // KillCandidates, Serialized* versions do not hold CgroupContext refs.
  struct SerializedCgroupRef {
   public:
    CgroupPath path;
    // id=nullopt represents a deleted cgroup which is undeserializable
    std::optional<CgroupContext::Id> id;
  };
  struct SerializedKillCandidate {
   public:
    SerializedCgroupRef target;
    SerializedCgroupRef killRoot;
    std::shared_ptr<std::vector<SerializedCgroupRef>> peers;
  };
  KillResult resumeFromPrekillHook(OomdContext& ctx);

  std::unordered_set<CgroupPath> cgroups_;
  std::unordered_set<CgroupPath> ruleset_cgroups_;
  bool recursive_{false};
  std::optional<int> postActionDelay_{std::nullopt};
  bool dry_{false};
  bool alwaysContinue_{false};
  bool debug_{false};
  bool kernelKill_{false};
  bool reapMemory_{true};
  bool logKmemallocPrekill_{false};
  bool boundCgroupKill_{false};
  std::unordered_set<uid_t> boundOwnerUids_;
  std::string boundAdmissionXattr_;
  // Detector groups for which this action only logs what it would kill
  std::unordered_set<std::string> dryDetectorGroups_;
  // dry_, or the firing detector group is in dryDetectorGroups_
  bool dryThisRun_{false};
  // Detector groups that consider only admitted trees of one work class
  // (bound mode); other groups consider every admitted tree.
  std::unordered_map<std::string, BoundKill::WorkClass>
      boundDetectorGroupClasses_;
  // The firing detector group and its required class, if it is mapped
  std::optional<std::pair<std::string, BoundKill::WorkClass>>
      requiredClassThisRun_;
  // Before kBoundMinObservation has passed since init, a kill made by a
  // previous oomd process may still be within its observation interval.
  std::chrono::steady_clock::time_point boundInitAt_{};

  // The last tree killed in bound mode, kept until its disposition is known.
  // fd keeps the killed object itself, so it is observed even if renamed and
  // never confused with a later cgroup at the same path.
  struct BoundKillRecord {
    std::optional<Fs::DirFd> fd;
    CgroupPath path;
    CgroupContext::Id id;
    KillUuid killUuid;
    std::chrono::steady_clock::time_point requestedAt;
    // The validated admission of the killed tree: who to tell, after systemd
    // removes the cgroup and its xattrs
    BoundKill::Admission admission;
    bool unresolvedReported{false};
  };
  // Set by boundKillCgroup when it writes cgroup.kill, for the record
  std::optional<BoundKill::Admission> boundActuated_{std::nullopt};
  std::optional<BoundKillRecord> lastBoundKill_{std::nullopt};

  enum class BoundDisposition {
    // Within the minimum observation interval
    OBSERVING,
    // The killed cgroup object no longer exists
    REMOVED,
    // No tasks and nothing charged
    EMPTY_RELEASED,
    // No tasks, but memory is still charged: release not shown
    EMPTY_CHARGED,
    // Tasks remain
    POPULATED,
    // Disposition could not be read
    UNKNOWN,
  };
  static const char* toString(BoundDisposition disposition);
  static bool settled(BoundDisposition disposition);
  struct BoundObservation {
    BoundDisposition disposition{BoundDisposition::UNKNOWN};
    std::optional<int64_t> memCurrent;
    std::string detail;
  };
  // Disposition of the cgroup object behind @param fd, whose path and id
  // were @param path and @param id when it was killed.
  static BoundObservation observeObject(
      const Fs::DirFd* fd,
      const CgroupPath& path,
      CgroupContext::Id id);
  BoundDisposition observeBoundKill();

  // One directory that the configured cgroup patterns name: opened, or why
  // it could not be opened. A path that no longer exists is not listed.
  struct BoundScopeEntry {
    CgroupPath path;
    SystemMaybe<Fs::DirFd> fd;
  };
  // Every directory the configured cgroup patterns name now, found without
  // skipping any entry it cannot read (unlike glob, which drops it), or why
  // the scope could not be listed completely.
  SystemMaybe<std::vector<BoundScopeEntry>> boundScopeInventory() const;
  // The names of the directories in @param dir matching the component
  // @param part, from a listing that completed without error; nullopt only
  // when opening @param dir itself shows it absent.
  SystemMaybe<std::optional<std::vector<std::string>>> boundListMatching(
      const std::string& dir,
      const std::string& part) const;

  /*
   * Returns why no new victim may be selected now, or nullopt. Clears the
   * last record once its tree is observed gone after the minimum interval.
   */
  std::optional<std::string> boundSelectionBlock(
      OomdContext& ctx,
      const std::vector<OomdContext::ConstCgroupContextRef>& candidates);

  // Returns why @param target is not an eligible whole tree, or nullopt
  // The validated admission when @param target is eligible as a whole,
  // otherwise why it is not
  std::variant<std::string, BoundKill::Admission> boundEligibility(
      const CgroupContext& target);
  std::optional<std::string> boundEligibilityRefusal(
      const CgroupContext& target);

  SystemMaybe<int> boundKillCgroup(
      const CgroupContext& target,
      const KillUuid& killUuid);

  struct ActivePrekillHook {
   public:
    std::unique_ptr<Engine::PrekillHookInvocation> hookInvocation;
    SerializedKillCandidate intendedVictim;
    std::vector<SerializedKillCandidate> nextBestOptionStack;
  };
  std::optional<ActivePrekillHook> prekillHookState_{std::nullopt};
};

} // namespace Oomd
