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

#include "oomd/plugins/BaseKillPlugin.h"

#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "oomd/Log.h"
#include "oomd/OomdContext.h"
#include "oomd/Stats.h"
#include "oomd/engine/Ruleset.h"
#include "oomd/include/Assert.h"
#include "oomd/include/CgroupPath.h"
#include "oomd/include/CoreStats.h"
#include "oomd/include/Types.h"
#include "oomd/plugins/BoundCgroupKill.h"
#include "oomd/util/Fs.h"
#include "oomd/util/ScopeGuard.h"
#include "oomd/util/Util.h"

#ifndef __NR_process_mrelease
#define __NR_process_mrelease 448
#endif

namespace {
static int pidfd_open(pid_t pid, unsigned int flags) noexcept {
  return ::syscall(SYS_pidfd_open, pid, flags);
}

static int process_mrelease(int pidfd, unsigned int flags) noexcept {
  return ::syscall(__NR_process_mrelease, pidfd, flags);
}

static int getMsSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

} // namespace

static auto constexpr kOomdKillInitiationTrustedXattr = "trusted.oomd_ooms";
static auto constexpr kOomdKillInitiationUserXattr = "user.oomd_ooms";
static auto constexpr kOomdKillCompletionTrustedXattr = "trusted.oomd_kill";
static auto constexpr kOomdKillCompletionUserXattr = "user.oomd_kill";
static auto constexpr kOomdKillUuidTrustedXattr = "trusted.oomd_kill_uuid";
static auto constexpr kOomdKillUuidUserXattr = "user.oomd_kill_uuid";
// Set on a tree immediately before a bound kill and never removed afterwards,
// so a restarted oomd still treats that tree as already acted on. Trusted
// xattrs need CAP_SYS_ADMIN, so a workload cannot forge or clear the marker.
static auto constexpr kOomdBoundKillTrustedXattr = "trusted.oomd_bound_kill";

namespace Oomd {

int BaseKillPlugin::init(
    const Engine::PluginArgs& args,
    const PluginConstructionContext& context) {
  argParser_.addArgumentCustom(
      "cgroup", cgroups_, [context](const std::string& cgroupStr) {
        return PluginArgParser::parseCgroup(context, cgroupStr);
      });
  argParser_.addArgumentCustom(
      "ruleset_cgroup",
      ruleset_cgroups_,
      [context](const std::string& cgroupStr) {
        return PluginArgParser::parseCgroup(context, cgroupStr);
      });

  argParser_.addArgument("recursive", recursive_);
  argParser_.addArgumentCustom(
      "post_action_delay", postActionDelay_, PluginArgParser::parseUnsignedInt);
  argParser_.addArgument("dry", dry_);
  argParser_.addArgument("always_continue", alwaysContinue_);
  argParser_.addArgument("debug", debug_);
  argParser_.addArgument("kernelkill", kernelKill_);
  argParser_.addArgument("reap_memory", reapMemory_);
  argParser_.addArgument("log_kmemalloc_prekill", logKmemallocPrekill_);
  argParser_.addArgument("bound_cgroup_kill", boundCgroupKill_);
  argParser_.addArgument("bound_admission_xattr", boundAdmissionXattr_);
  argParser_.addArgumentCustom(
      "dry_detectorgroups", dryDetectorGroups_, [](const std::string& str) {
        std::unordered_set<std::string> groups;
        for (const auto& tok : Util::split(str, ',')) {
          groups.insert(tok);
        }
        if (groups.empty()) {
          throw std::invalid_argument("empty detector group list");
        }
        return groups;
      });
  argParser_.addArgumentCustom(
      "bound_detectorgroup_classes",
      boundDetectorGroupClasses_,
      [](const std::string& str) {
        // <detector group>:<class>[,<detector group>:<class>...]. Group names
        // may contain spaces but not ',' or ':'. Only a restricting class may
        // be required; anything unknown fails the configuration.
        std::unordered_map<std::string, BoundKill::WorkClass> classes;
        for (const auto& tok : Util::split(str, ',')) {
          const auto colon = tok.find(':');
          if (colon == std::string::npos || colon == 0 ||
              tok.find(':', colon + 1) != std::string::npos) {
            throw std::invalid_argument(
                "expected <detector group>:<class>, got '" + tok + "'");
          }
          auto workClass = BoundKill::parseWorkClass(tok.substr(colon + 1));
          if (workClass != BoundKill::WorkClass::IO_PRODUCER) {
            throw std::invalid_argument(
                "unsupported class in '" + tok + "'; only io-producer");
          }
          if (!classes.emplace(tok.substr(0, colon), *workClass).second) {
            throw std::invalid_argument("detector group mapped twice: " + tok);
          }
        }
        if (classes.empty()) {
          throw std::invalid_argument("empty detector group class list");
        }
        return classes;
      });
  argParser_.addArgumentCustom(
      "bound_owner_uids", boundOwnerUids_, [](const std::string& str) {
        std::unordered_set<uid_t> uids;
        for (const auto& tok : Util::split(str, ',')) {
          uids.insert(
              static_cast<uid_t>(PluginArgParser::parseUnsignedInt(tok)));
        }
        if (uids.empty()) {
          throw std::invalid_argument("empty owner list");
        }
        return uids;
      });

  if (!argParser_.parse(args)) {
    return 1;
  }

  if (boundCgroupKill_) {
    // The bound mode kills one declared tree as a whole, without freezing,
    // and stops the action chain after a kill. Refuse combinations that would
    // freeze, split the tree or bypass the post-kill pause.
    if (kernelKill_) {
      OLOG << "bound_cgroup_kill is incompatible with kernelkill";
      return 1;
    }
    if (recursive_) {
      OLOG << "bound_cgroup_kill is incompatible with recursive";
      return 1;
    }
    // The bound scope must be exactly the `cgroup` patterns, so that a fresh
    // process can inventory every object an earlier kill may have marked.
    if (!ruleset_cgroups_.empty()) {
      OLOG << "bound_cgroup_kill is incompatible with ruleset_cgroup";
      return 1;
    }
    if (alwaysContinue_) {
      OLOG << "bound_cgroup_kill is incompatible with always_continue";
      return 1;
    }
    if (postActionDelay_ && *postActionDelay_ < kBoundMinObservation.count()) {
      OLOG << "bound_cgroup_kill needs post_action_delay >= "
           << kBoundMinObservation.count();
      return 1;
    }
    // Eligibility needs an explicit, object-bound admission by the work's
    // launcher; tree shape alone does not establish it. Only a trusted.*
    // xattr, which needs CAP_SYS_ADMIN to write, cannot be forged by the
    // workload.
    if (!boundAdmissionXattr_.starts_with("trusted.") ||
        boundAdmissionXattr_.size() == std::string("trusted.").size()) {
      OLOG << "bound_cgroup_kill needs bound_admission_xattr=trusted.*";
      return 1;
    }
    boundInitAt_ = boundNow();
  } else if (
      !boundOwnerUids_.empty() || !boundAdmissionXattr_.empty() ||
      !boundDetectorGroupClasses_.empty()) {
    OLOG << "bound_owner_uids, bound_admission_xattr and "
            "bound_detectorgroup_classes need bound_cgroup_kill";
    return 1;
  }

  // Success
  return 0;
}

void BaseKillPlugin::prerun(OomdContext& /* unused */) {
  if (boundCgroupKill_ && lastBoundKill_) {
    observeBoundKill();
  }
}

Engine::PluginRet BaseKillPlugin::run(OomdContext& ctx) {
  KillResult ret;
  const auto& detectorgroup = ctx.getActionContext().detectorgroup;
  dryThisRun_ = dry_ || dryDetectorGroups_.contains(detectorgroup);
  requiredClassThisRun_ = std::nullopt;
  if (auto it = boundDetectorGroupClasses_.find(detectorgroup);
      it != boundDetectorGroupClasses_.end()) {
    requiredClassThisRun_ = *it;
  }

  if (prekillHookState_) {
    ret = resumeFromPrekillHook(ctx);
  } else {
    ret = tryToKillSomething(
        ctx, ctx.addToCacheAndGet(cgroups_, ruleset_cgroups_));
  }

  if (ret == KillResult::DEFER) {
    return Engine::PluginRet::ASYNC_PAUSED;
  }

  if (prekillHookState_ != std::nullopt) {
    OLOG << "Error: there shouldn't be a running prekill hook"
            " once we're done with a kill cycle";
    prekillHookState_ = std::nullopt;
  }

  if (ret == KillResult::FAILED || alwaysContinue_) {
    return Engine::PluginRet::CONTINUE;
  }

  auto ruleset = ctx.getInvokingRuleset();
  if (ruleset && postActionDelay_) {
    (*ruleset)->pause_actions(std::chrono::seconds(*postActionDelay_));
  }
  return Engine::PluginRet::STOP;
}

BaseKillPlugin::KillResult BaseKillPlugin::resumeFromPrekillHook(
    OomdContext& ctx) {
  OCHECK(prekillHookState_ != std::nullopt);

  if (prekillHookState_->hookInvocation->didFinish()) {
    OLOG << "pre-kill hook finished for Ruleset="
         << ctx.getActionContext().ruleset_name;
  } else if (pastPrekillHookTimeout(ctx)) {
    OLOG << "pre-kill hook timed out for Ruleset="
         << ctx.getActionContext().ruleset_name;
  } else {
    OLOG << "Still running pre-kill hook for Ruleset="
         << ctx.getActionContext().ruleset_name;
    return KillResult::DEFER;
  }

  auto deserializeCgroupRef = [&](const SerializedCgroupRef& sc)
      -> std::optional<OomdContext::ConstCgroupContextRef> {
    if (auto cgroupCtx = ctx.addToCacheAndGet(sc.path)) {
      // Check inodes match and not a re-created cgroup. nullopt ids mean
      // deleted cgroups, which are never equal to each other.
      auto id = cgroupCtx->get().id();
      if (id.has_value() && sc.id.has_value() && *id == *sc.id) {
        return cgroupCtx;
      }
    }
    return std::nullopt;
  };

  // memoize deserializePeerGroup by serialized peer group pointer
  std::map<
      std::vector<SerializedCgroupRef>*,
      std::shared_ptr<std::vector<OomdContext::ConstCgroupContextRef>>>
      memoizedPeerGroups;
  auto deserializePeerGroup =
      [&](std::vector<SerializedCgroupRef>* serializedPeers) {
        auto it = memoizedPeerGroups.find(serializedPeers);
        if (it != memoizedPeerGroups.end()) {
          return it->second;
        }
        auto deserializedPeers =
            std::make_shared<std::vector<OomdContext::ConstCgroupContextRef>>();
        for (const auto& peer : *serializedPeers) {
          if (auto peerCgroupCtx = deserializeCgroupRef(peer)) {
            deserializedPeers->emplace_back(*peerCgroupCtx);
          }
        }
        memoizedPeerGroups[serializedPeers] = deserializedPeers;
        return deserializedPeers;
      };

  auto deserializeKillCandidate =
      [&](const SerializedKillCandidate& skc) -> std::optional<KillCandidate> {
    if (auto candidateCtx = deserializeCgroupRef(skc.target)) {
      if (auto killRootCtx = deserializeCgroupRef(skc.killRoot)) {
        return KillCandidate{
            .cgroupCtx = *candidateCtx,
            .killRoot = *killRootCtx,
            .peers = deserializePeerGroup(skc.peers.get())};
      }
    }

    return std::nullopt;
  };

  // pull state out of prekillHookState and clear it to delete the invocation
  auto intendedVictim = std::move(prekillHookState_->intendedVictim);
  auto serializedNextBestOptionStack =
      std::move(prekillHookState_->nextBestOptionStack);
  prekillHookState_ = std::nullopt;

  // Try to kill intended victim
  if (auto intendedCandidate = deserializeKillCandidate(intendedVictim)) {
    if (tryToLogAndKillCgroup(ctx, *intendedCandidate)) {
      return KillResult::SUCCESS;
    }
  } else {
    // intendedCandidate isn't deserializable means someone else removed it
    // before we could. Consider that they did our job for us. If we still
    // need to kill something detectors will fire again in the next interval and
    // start a fresh kill cycle.
    return KillResult::FAILED;
  }

  std::vector<KillCandidate> nextBestOptionStack;
  for (const auto& skc : serializedNextBestOptionStack) {
    if (auto candidate = deserializeKillCandidate(skc)) {
      nextBestOptionStack.emplace_back(*candidate);
    } else {
      // candidate isn't deserializable means someone else killed it before we
      // got a chance to. resumeTryingToKillSomething gets to the point where it
      // would have killed candidate, consider the other folks to have done our
      // job for us. Don't keep going further down the DFS stack looking for
      // another cgroup to kill. This means removing all candidates *lower* in
      // the stack, or *earlier* in the vector.
      nextBestOptionStack.clear();
    }
  }
  serializedNextBestOptionStack.clear();

  return resumeTryingToKillSomething(ctx, std::move(nextBestOptionStack), true);
}

BaseKillPlugin::KillResult BaseKillPlugin::tryToKillSomething(
    OomdContext& ctx,
    const std::vector<OomdContext::ConstCgroupContextRef>& initialCgroups) {
  std::vector<KillCandidate> nextBestOptionStack;

  if (boundCgroupKill_) {
    if (auto block = boundSelectionBlock(ctx, initialCgroups)) {
      OLOG << "bound kill: no new victim for Ruleset="
           << ctx.getActionContext().ruleset_name << ": " << *block;
      return KillResult::FAILED;
    }
  }

  // In bound mode only eligible trees are ranked: the ranking's thresholds
  // derive from the candidate set, so an ineligible tree must not change
  // which eligible tree is chosen.
  std::vector<OomdContext::ConstCgroupContextRef> eligible;
  if (boundCgroupKill_) {
    for (const auto& cgroupCtx : initialCgroups) {
      if (auto refusal = boundEligibilityRefusal(cgroupCtx.get())) {
        OLOG << "bound kill: excluding "
             << cgroupCtx.get().cgroup().relativePath() << ": " << *refusal;
      } else {
        eligible.push_back(cgroupCtx);
      }
    }
  }
  const auto& rankable = boundCgroupKill_ ? eligible : initialCgroups;

  auto sorted =
      std::make_shared<std::vector<OomdContext::ConstCgroupContextRef>>(
          rankForKilling(ctx, rankable));
  OomdContext::dump(*sorted, !debug_);

  // push the lowest ranked sibling onto the nextBestOptionStack first, so
  // the highest ranked sibling is on top
  reverse(sorted->begin(), sorted->end());
  for (const auto& cgroupCtx : *sorted) {
    nextBestOptionStack.emplace_back(
        KillCandidate{
            .cgroupCtx = cgroupCtx,
            // killRoots are the initialCgroups
            .killRoot = cgroupCtx,
            .peers = sorted});
  }

  return resumeTryingToKillSomething(
      ctx, std::move(nextBestOptionStack), false);
}

// DFS down tree looking for best kill target. Keep a nextBestOptionStack
// (instead of just the current target) because if killing fails, we try the
// next-best target. This may involve backtracking up the tree. The
// nextBestOptionStack tracks (cgroup, siblings) because ologKillTarget needs
// to know what peers a cgroup was compared to when it was picked.
// initialCgroups are treated as siblings.
BaseKillPlugin::KillResult BaseKillPlugin::resumeTryingToKillSomething(
    OomdContext& ctx,
    std::vector<KillCandidate> nextBestOptionStack,
    bool hasTriedToKillSomethingAlready) {
  OCHECK_EXCEPT(
      prekillHookState_ == std::nullopt,
      std::runtime_error(
          "Shouldn't be trying to kill anything while pre-kill"
          " hook is still running"));

  std::optional<KillCandidate> firstKillCandidate = std::nullopt;

  while (!nextBestOptionStack.empty()) {
    const KillCandidate candidate = nextBestOptionStack.back();
    nextBestOptionStack.pop_back();

    bool mayRecurse =
        recursive_ && !candidate.cgroupCtx.get().oom_group().value_or(false);
    if (mayRecurse) {
      auto children = ctx.addChildrenToCacheAndGet(candidate.cgroupCtx.get());
      if (children.size() > 0) {
        ologKillTarget(ctx, candidate.cgroupCtx.get(), *candidate.peers);

        auto sorted =
            std::make_shared<std::vector<OomdContext::ConstCgroupContextRef>>(
                rankForKilling(ctx, children));

        OomdContext::dump(*sorted, !debug_);

        // push the lowest ranked sibling onto the nextBestOptionStack first,
        // so the highest ranked sibling is on top
        reverse(sorted->begin(), sorted->end());
        for (const auto& cgroupCtx : *sorted) {
          nextBestOptionStack.emplace_back(
              KillCandidate{
                  .cgroupCtx = cgroupCtx,
                  // killRoot is nullopt when peers are themselves
                  // the roots, in the first call. Each cgroup is then
                  // its own killRoot.
                  .killRoot = candidate.killRoot,
                  .peers = sorted});
        }

        continue;
      }
    }

    // Skip trying to kill an empty cgroup, which would unfairly increment the
    // empty cgroup's kill counters and pollute the logs. We get into a
    // situation where we try to kill empty cgroups when a cgroup marked
    // PREFER is not the source of pressure: KillMemoryGrowth will kill the
    // PREFER cgroup first, but that won't fix the problem so it will kill
    // again; on the second time around, it first targets the now-empty PREFER
    // cgroup before moving on to a better victim.
    // There is another scenario where we killed a cgroup but the processes do
    // not go away because init is stuck or process stuck in D state etc. With
    // process_mrelease, we can release all anon memory of the processes
    // regardless of their states. Anonymous memory swapped into zswap is
    // accounted as kernel memory instead of anon, but is also released when
    // the processes exit. Skip only when both usages are zero.
    if (!candidate.cgroupCtx.get().is_populated().value_or(true) ||
        (candidate.cgroupCtx.get().anon_usage() == 0 &&
         candidate.cgroupCtx.get().zswap_usage().value_or(0) == 0)) {
      if (!hasTriedToKillSomethingAlready && !firstKillCandidate) {
        firstKillCandidate = candidate;
      }
      continue;
    }

    if (boundCgroupKill_) {
      // Recheck after ranking. Exclude, rather than split or widen, a tree
      // that is no longer eligible as a whole; the next-ranked tree is then
      // considered.
      if (auto refusal = boundEligibilityRefusal(candidate.cgroupCtx.get())) {
        OLOG << "bound kill: excluding "
             << candidate.cgroupCtx.get().cgroup().relativePath() << ": "
             << *refusal;
        continue;
      }
    }

    ologKillTarget(ctx, candidate.cgroupCtx.get(), *candidate.peers);

    if (!pastPrekillHookTimeout(ctx)) {
      auto hookInvocation = ctx.firePrekillHook(candidate.cgroupCtx.get());
      if (hookInvocation && !(*hookInvocation)->didFinish()) {
        auto serializeCgroupRef = [&](const CgroupContext& cgroupCtx) {
          // cgroupCtx.id() may be nullopt, which means the cgroup is deleted
          return SerializedCgroupRef{
              .path = cgroupCtx.cgroup(), .id = cgroupCtx.id()};
        };

        // memoize serializePeerGroup by unserialized peer group pointer
        std::map<
            const std::vector<OomdContext::ConstCgroupContextRef>*,
            std::shared_ptr<std::vector<SerializedCgroupRef>>>
            memoizedPeerGroups;
        auto serializePeerGroup =
            [&](const std::vector<OomdContext::ConstCgroupContextRef>* peers) {
              auto it = memoizedPeerGroups.find(peers);
              if (it != memoizedPeerGroups.end()) {
                return it->second;
              }
              auto serializedPeers =
                  std::make_shared<std::vector<SerializedCgroupRef>>();
              for (const auto& peer : *peers) {
                serializedPeers->emplace_back(serializeCgroupRef(peer));
              }
              memoizedPeerGroups[peers] = serializedPeers;
              return serializedPeers;
            };

        auto serializeKillCandidate = [&](const KillCandidate& kc) {
          return SerializedKillCandidate{
              .target = serializeCgroupRef(kc.cgroupCtx),
              .killRoot = serializeCgroupRef(kc.cgroupCtx),
              .peers = serializePeerGroup(kc.peers.get())};
        };

        prekillHookState_ = ActivePrekillHook{
            .hookInvocation = std::move(*hookInvocation),
            .intendedVictim = serializeKillCandidate(candidate)};

        for (KillCandidate& kc : nextBestOptionStack) {
          prekillHookState_->nextBestOptionStack.emplace_back(
              serializeKillCandidate(kc));
        }

        return KillResult::DEFER;
      }
    }

    hasTriedToKillSomethingAlready = true;
    if (tryToLogAndKillCgroup(ctx, candidate)) {
      return KillResult::SUCCESS;
    }
  }

  if (!hasTriedToKillSomethingAlready) {
    KillUuid killUuid = generateKillUuid();
    auto actionContext = ctx.getActionContext();

    // We haven't tried to kill anything yet. If firstKillCandidate is unset,
    // then nextBestOptionStack must be provided empty, likely because plugin's
    // rankForKilling() returns empty result, i.e. all candidates have low usage
    // of the threshold resource. If firstKillCandidate is set, then all the
    // candidates must be empty or have no kill-reclaimable memory.
    auto errorMsg = firstKillCandidate.has_value()
        ? "All kill candidate cgroups are empty or have no reclaimable memory"
        : "No kill candidate cgroups";
    dumpKillInfo(
        firstKillCandidate,
        actionContext,
        killUuid,
        false,
        dryThisRun_,
        errorMsg,
        {});
  }

  return KillResult::FAILED;
}

bool BaseKillPlugin::pastPrekillHookTimeout(const OomdContext& ctx) const {
  auto timeout = ctx.getActionContext().prekill_hook_timeout_ts;
  return timeout.has_value() && std::chrono::steady_clock::now() > timeout;
}

BaseKillPlugin::BaseKillPlugin() {
  /*
   * Initializes kKillsKey in stats for immediate reporting,
   * rather than waiting for first occurrence
   */
  Oomd::setStat(CoreStats::kKillsKey, 0);
}

int BaseKillPlugin::getAndTryToKillPids(const CgroupContext& target) {
  static constexpr size_t streamSize = 20;
  int nrKilled = 0;

  const auto fd = ::openat(target.fd().fd(), Fs::kProcsFile, O_RDONLY);
  if (fd == -1) {
    return 0;
  }
  auto fp = ::fdopen(fd, "r");
  if (fp == nullptr) {
    ::close(fd);
    return 0;
  }
  std::vector<int> pids;
  char* line = nullptr;
  size_t len = 0;
  ssize_t read;
  errno = 0;
  while ((read = ::getline(&line, &len, fp)) != -1) {
    OCHECK(line != nullptr);
    pids.push_back(std::stoi(line));
    if (pids.size() == streamSize) {
      nrKilled += tryToKillPids(pids);
      pids.clear();
    }
  }
  nrKilled += tryToKillPids(pids);
  ::free(line);
  ::fclose(fp);

  // target.children is cached, and may be stale
  if (const auto& children = target.children()) {
    for (const auto& childName : *children) {
      if (auto childCtx =
              target.oomd_ctx().addChildToCacheAndGet(target, childName)) {
        nrKilled += getAndTryToKillPids(*childCtx);
      }
    }
  }

  return nrKilled;
}

int BaseKillPlugin::dumpMemoryStat(const CgroupContext& target) {
  auto stats =
      Fs::readFileByLine(Fs::Fd::openat(target.fd(), Fs::kMemStatFile));
  if (!stats) {
    return 1;
  }
  OLOG << "memory.stat for " + target.cgroup().relativePath() + ": ";
  for (auto& line : *stats) {
    OLOG << line;
  }

  return 0;
}

bool BaseKillPlugin::reapProcess(pid_t pid) {
  const int pidfd = ::pidfd_open(pid, 0);
  if (pidfd < 0) {
    if (errno != ESRCH) {
      OLOG << "pidfd_open " << pid << " failed: " << Util::strerror_r();
    }
    return false;
  }
  OOMD_SCOPE_EXIT {
    ::close(pidfd);
  };

  if (::process_mrelease(pidfd, 0) < 0) {
    if (errno != ESRCH) {
      OLOG << "process_mrelease " << pid << " failed: " << Util::strerror_r();
    }
    return false;
  }
  return true;
}

int BaseKillPlugin::reapCgroupRecursively(const CgroupContext& target) {
  int reaped = 0;
  if (const auto& children = target.children()) {
    for (const auto& childName : *children) {
      if (auto childCtx =
              target.oomd_ctx().addChildToCacheAndGet(target, childName)) {
        reaped += reapCgroupRecursively(*childCtx);
      }
    }
  }

  if (const auto& pids = Fs::getPidsAt(target.fd())) {
    for (int pid : *pids) {
      reaped += reapProcess(pid);
    }
  }

  return reaped;
}

SystemMaybe<int> BaseKillPlugin::tryToKillCgroup(
    const CgroupContext& target,
    const KillUuid& killUuid,
    bool dry,
    KillCgroupStats& stats) {
  using namespace std::chrono_literals;
  const auto killStart = std::chrono::steady_clock::now();

  const std::string& cgroupPath = target.cgroup().absolutePath();

  int lastNrKilled = 0;
  int nrKilled = 0;
  int tries = 10;

  if (dry) {
    OLOG << "OOMD: In dry-run mode; would have tried to kill " << cgroupPath;
    return true;
  }

  if (boundCgroupKill_) {
    // No process_mrelease: reaping reads numeric PIDs from cgroup.procs and
    // opens them, and a PID reused after the kill would name an unrelated
    // process. The kernel releases the killed tree's memory itself.
    auto maybeKilled = boundKillCgroup(target, killUuid);
    stats.totalDurMs = getMsSince(killStart);
    return maybeKilled;
  }

  if (kernelKill_) {
    OLOG << "Trying to kill " << cgroupPath
         << " with cgroup.freeze and cgroup.kill";
  } else {
    OLOG << "Trying to kill " << cgroupPath;
  }

  if (dumpMemoryStat(target)) {
    OLOG << "Failed to open " << cgroupPath << "/memory.stat";
  }

  reportKillUuidToXattr(cgroupPath, killUuid);
  reportKillInitiationToXattr(cgroupPath);

  if (kernelKill_) {
    if (auto maybeFreezed = Fs::writeFreezeAt(target.fd(), 1); !maybeFreezed) {
      OLOG << "Failed to freeze cgroup " << cgroupPath
           << ", proceed to kill without freezing: "
           << maybeFreezed.error().what();
    }

    auto procsBeforeKill = Fs::readPidsCurrentAt(target.fd());
    auto populated = Fs::readIsPopulatedAt(target.fd());

    if (!populated) {
      return SYSTEM_ERROR(populated.error(), "Failed to read cgroup.events");
    }
    if (!populated.value()) {
      return 0;
    }
    auto maybeKilled = Fs::writeKillAt(target.fd());
    if (!maybeKilled) {
      return SYSTEM_ERROR(
          maybeKilled.error(), "Failed to kill cgroup with cgroup.kill");
    }
    if (!procsBeforeKill || procsBeforeKill.value() == 0) {
      // Placeholder if we cannot figure out how many we actually killed
      nrKilled = 1;
    } else {
      nrKilled = procsBeforeKill.value();
    }
  } else {
    while (tries--) {
      // Descendent cgroups created during killing will be missed because
      // getAndTryToKillPids reads cgroup children from OomdContext's cache

      nrKilled += getAndTryToKillPids(target);

      if (nrKilled == lastNrKilled) {
        break;
      }

      // Give it a breather before killing again
      //
      // Don't sleep after the first round of kills b/c the majority of the
      // time the sleep isn't necessary. The system responds fast enough.
      if (lastNrKilled) {
        std::this_thread::sleep_for(1s);
      }

      lastNrKilled = nrKilled;
    }
  }

  if (reapMemory_ && nrKilled > 0) {
    OLOG << "Reaping processes in " << target.cgroup().absolutePath();
    const auto reapStart = std::chrono::steady_clock::now();
    stats.nrReaped = reapCgroupRecursively(target);
    stats.reapDurMs = getMsSince(reapStart);
    OLOG << "Reaped " << *stats.nrReaped << " processes in " << *stats.reapDurMs
         << "ms";
  }

  reportKillCompletionToXattr(cgroupPath, nrKilled);

  stats.totalDurMs = getMsSince(killStart);
  return nrKilled;
}

int BaseKillPlugin::tryToKillPids(const std::vector<int>& pids) {
  std::ostringstream buf;
  int nrKilled = 0;

  for (int pid : pids) {
    auto statusPath = std::string("/proc/") + std::to_string(pid) + "/status";
    auto status = Fs::readFileByLine(statusPath);
    // Ignore dead processes. Their parent process will reap them.
    bool dead = false;
    if (status) {
      for (auto& line : *status) {
        if (line.starts_with("State:")) {
          if (line.ends_with("X (dead)") || line.ends_with("Z (zombie)")) {
            dead = true;
          }
          break;
        }
      }
    }
    if (dead) {
      continue;
    }

    auto commPath = std::string("/proc/") + std::to_string(pid) + "/comm";
    auto comm = Fs::readFileByLine(commPath);

    if (comm && comm->size()) {
      buf << " " << pid << "(" << comm.value()[0] << ")";
    } else {
      buf << " " << pid;
    }

    if (::kill(static_cast<pid_t>(pid), SIGKILL) == 0) {
      nrKilled++;
    } else {
      buf << "[E" << errno << "]";
    }
  }
  if (buf.tellp()) {
    OLOG << "Killed " << nrKilled << ":" << buf.str();
  }
  return nrKilled;
}

BaseKillPlugin::KillUuid BaseKillPlugin::generateKillUuid() const {
  return Util::generateUuid();
}

std::string BaseKillPlugin::getxattr(
    const std::string& path,
    const std::string& attr) {
  auto ret = Fs::getxattr(path, attr);
  if (!ret) {
    OLOG << "Failed to get xattr " << attr << " on " << path << ": "
         << ret.error().what();
    return "";
  }
  return *ret;
}

bool BaseKillPlugin::setxattr(
    const std::string& path,
    const std::string& attr,
    const std::string& val) {
  if (auto maybe = Fs::setxattr(path, attr, val); !maybe) {
    OLOG << "Failed to set xattr " << attr << "=" << val << " on " << path
         << ": " << maybe.error().what();
    return false;
  }
  return true;
}

void BaseKillPlugin::reportKillInitiationToXattr(
    const std::string& cgroupPath) {
  // Helper function that reports kill initiation to an extended attribute
  const auto reportKillHelperFunc = [this,
                                     &cgroupPath](const std::string& xattr) {
    auto prevXattrStr = getxattr(cgroupPath, xattr);
    const int prevXattr = std::stoi(prevXattrStr != "" ? prevXattrStr : "0");
    std::string newXattrStr = std::to_string(prevXattr + 1);

    if (setxattr(cgroupPath, xattr, newXattrStr)) {
      OLOG << "Set xattr " << xattr << "=" << newXattrStr << " on "
           << cgroupPath;
    }
  };
  reportKillHelperFunc(kOomdKillInitiationTrustedXattr);
  reportKillHelperFunc(kOomdKillInitiationUserXattr);
}

void BaseKillPlugin::reportKillCompletionToXattr(
    const std::string& cgroupPath,
    int numProcsKilled) {
  // Helper function that reports kill completion to an extended attribute
  const auto reportKillHelperFunc = [this, &cgroupPath, numProcsKilled](
                                        const std::string& xattr) {
    auto prevXattrStr = getxattr(cgroupPath, xattr);
    const int prevXattr = std::stoi(prevXattrStr != "" ? prevXattrStr : "0");
    std::string newXattrStr = std::to_string(prevXattr + numProcsKilled);

    if (setxattr(cgroupPath, xattr, newXattrStr)) {
      OLOG << "Set xattr " << xattr << "=" << newXattrStr << " on "
           << cgroupPath;
    }
  };

  reportKillHelperFunc(kOomdKillCompletionTrustedXattr);
  reportKillHelperFunc(kOomdKillCompletionUserXattr);
}

void BaseKillPlugin::reportKillUuidToXattr(
    const std::string& cgroupPath,
    const std::string& killUuid) {
  // Helper function that reports kill uuid to an extended attribute
  const auto reportKillHelperFunc = [this, &cgroupPath, &killUuid](
                                        const std::string& xattr) {
    if (setxattr(cgroupPath, xattr, killUuid)) {
      OLOG << "Set xattr " << xattr << "=" << killUuid << " on " << cgroupPath;
    }
  };

  reportKillHelperFunc(kOomdKillUuidTrustedXattr);
  reportKillHelperFunc(kOomdKillUuidUserXattr);
}

bool BaseKillPlugin::tryToLogAndKillCgroup(
    const OomdContext& ctx,
    const KillCandidate& candidate) {
  KillUuid killUuid = generateKillUuid();
  auto actionContext = ctx.getActionContext();
  auto& target = candidate.cgroupCtx.get();
  auto& cgroupPath = target.cgroup().relativePath();

  KillCgroupStats stats;
  auto maybeNrKilled = tryToKillCgroup(target, killUuid, dryThisRun_, stats);
  auto nrKilled = maybeNrKilled ? *maybeNrKilled : 0;

  if (boundCgroupKill_ && !dryThisRun_ && nrKilled > 0 && boundActuated_) {
    // A record whose fd or id is unavailable can never be observed settled,
    // so it blocks further victims rather than being dropped.
    auto fd = target.fd().openChildDir(".");
    lastBoundKill_ = BoundKillRecord{
        .fd = fd ? std::make_optional(std::move(*fd)) : std::nullopt,
        .path = target.cgroup(),
        .id = target.id().value_or(0),
        .killUuid = killUuid,
        .requestedAt = boundNow(),
        .admission = std::move(*boundActuated_)};
  }
  boundActuated_ = std::nullopt;

  std::optional<std::string> errorMsg = std::nullopt;
  if (!maybeNrKilled) {
    errorMsg = maybeNrKilled.error().what();
    OLOG << "Failed to kill cgroup " << cgroupPath << ": " << *errorMsg;
  } else if (*maybeNrKilled == 0) {
    OLOG << "No processed killed from " << cgroupPath;
  } else {
    auto memPressure = target.mem_pressure().value_or(ResourcePressure{});
    std::ostringstream oss;
    oss << std::setprecision(2) << std::fixed;
    oss << memPressure.sec_10 << " " << memPressure.sec_60 << " "
        << memPressure.sec_300 << " " << cgroupPath << " "
        << target.current_usage().value_or(0) << " " << "ruleset:["
        << actionContext.ruleset_name << "] " << "detectorgroup:["
        << actionContext.detectorgroup << "] "
        << "killer:" << (dryThisRun_ ? "(dry)" : "") << getName() << " v2";
    if (!dryThisRun_) {
      Oomd::incrementStat(CoreStats::kKillsKey, 1);
    }
    OOMD_KMSG_LOG(oss.str(), "oomd kill");

    // NOTE: This is a temporary hack make sure everything is written to
    // dmesg after oomd kill so we don't bother to change oomd to
    // parse information before the representative line which marks the
    // beginning of a oom event.
    if (logKmemallocPrekill_) {
      std::ifstream fp("/tmp/oomd_kmemalloc_profiler");
      if (fp.is_open()) {
        std::string line;
        while (std::getline(fp, line)) {
          OOMD_KMSG_LOG(line, "");
        }
        fp.close();
      }
    }
  }

  dumpKillInfo(
      candidate,
      actionContext,
      killUuid,
      nrKilled,
      dryThisRun_,
      errorMsg,
      stats);

  return nrKilled > 0;
}

std::chrono::steady_clock::time_point BaseKillPlugin::boundNow() const {
  return std::chrono::steady_clock::now();
}

uid_t BaseKillPlugin::boundCustodianUid() const {
  return 0;
}

SystemMaybe<std::optional<std::string>> BaseKillPlugin::getBoundMarker(
    const Fs::DirFd& dirfd) {
  return Fs::getxattrAt(dirfd, kOomdBoundKillTrustedXattr);
}

SystemMaybe<Unit> BaseKillPlugin::setBoundMarker(
    const Fs::DirFd& dirfd,
    const std::string& killUuid) {
  if (::fsetxattr(
          dirfd.fd(),
          kOomdBoundKillTrustedXattr,
          killUuid.data(),
          killUuid.size(),
          XATTR_CREATE) != 0) {
    return SYSTEM_ERROR(errno);
  }
  return noSystemError();
}

SystemMaybe<std::optional<std::string>> BaseKillPlugin::readAdmissionRecord(
    const Fs::DirFd& dirfd) {
  return Fs::getxattrAt(dirfd, boundAdmissionXattr_);
}

SystemMaybe<std::optional<std::string>> BaseKillPlugin::readInvocationId(
    const Fs::DirFd& dirfd) {
  // systemd's system manager sets both; a user manager may set neither.
  for (const char* attr : {"trusted.invocation_id", "user.invocation_id"}) {
    auto value = Fs::getxattrAt(dirfd, attr);
    if (!value) {
      return SYSTEM_ERROR(value.error());
    }
    if (value->has_value()) {
      return value;
    }
  }
  return std::optional<std::string>{};
}

SystemMaybe<Unit> BaseKillPlugin::clearBoundMarker(const Fs::DirFd& dirfd) {
  if (::fremovexattr(dirfd.fd(), kOomdBoundKillTrustedXattr) != 0) {
    return SYSTEM_ERROR(errno);
  }
  return noSystemError();
}

const char* BaseKillPlugin::toString(BoundDisposition disposition) {
  switch (disposition) {
    case BoundDisposition::OBSERVING:
      return "observing";
    case BoundDisposition::REMOVED:
      return "cgroup removed";
    case BoundDisposition::EMPTY_RELEASED:
      return "tasks gone, nothing charged";
    case BoundDisposition::EMPTY_CHARGED:
      return "tasks gone, memory still charged";
    case BoundDisposition::POPULATED:
      return "still populated";
    case BoundDisposition::UNKNOWN:
      return "unknown";
  }
  __builtin_unreachable();
}

bool BaseKillPlugin::settled(BoundDisposition disposition) {
  return disposition == BoundDisposition::REMOVED ||
      disposition == BoundDisposition::EMPTY_RELEASED;
}

BaseKillPlugin::BoundObservation BaseKillPlugin::observeObject(
    const Fs::DirFd* fd,
    const CgroupPath& path,
    CgroupContext::Id id) {
  BoundObservation obs;
  if (fd == nullptr || id == 0) {
    obs.detail = "cgroup object identity unavailable";
    return obs;
  }
  auto populated = Fs::readIsPopulatedAt(*fd);
  if (populated) {
    if (*populated) {
      obs.disposition = BoundDisposition::POPULATED;
    } else if (auto mem = Fs::readMemcurrentAt(*fd)) {
      obs.memCurrent = *mem;
      obs.disposition = *mem == 0 ? BoundDisposition::EMPTY_RELEASED
                                  : BoundDisposition::EMPTY_CHARGED;
    } else {
      obs.detail =
          std::string("memory.current unreadable: ") + mem.error().what();
    }
    return obs;
  }

  // A removed cgroup's control files vanish, so the read fails with ENOENT
  // or ENODEV. Count it as removed only if the path also no longer names
  // this object; any other failure leaves the disposition unknown.
  const int err = populated.error().code().value();
  if (err != ENOENT && err != ENODEV) {
    obs.detail =
        std::string("cgroup.events unreadable: ") + populated.error().what();
    return obs;
  }
  struct ::stat buf;
  if (::stat(path.absolutePath().c_str(), &buf) != 0) {
    if (errno == ENOENT) {
      obs.disposition = BoundDisposition::REMOVED;
    } else {
      obs.detail = "cannot stat " + path.absolutePath();
    }
  } else if (static_cast<uint64_t>(buf.st_ino) != id) {
    obs.disposition = BoundDisposition::REMOVED;
    obs.detail = "path now names a different cgroup";
  } else {
    obs.detail = "control files gone but path still names the object";
  }
  return obs;
}

BaseKillPlugin::BoundDisposition BaseKillPlugin::observeBoundKill() {
  OCHECK(lastBoundKill_ != std::nullopt);
  auto& record = *lastBoundKill_;
  const auto elapsed = boundNow() - record.requestedAt;
  const auto elapsedS =
      std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();

  const auto obs =
      observeObject(record.fd ? &*record.fd : nullptr, record.path, record.id);

  std::ostringstream oss;
  oss << std::setprecision(2) << std::fixed;
  oss << "bound kill observation: uuid=" << record.killUuid
      << " cgroup=" << record.path.relativePath() << " "
      << BoundKill::describe(record.admission) << " elapsed=" << elapsedS
      << "s disposition=" << toString(obs.disposition);
  if (obs.memCurrent) {
    oss << " memory.current=" << *obs.memCurrent;
  }
  if (!obs.detail.empty()) {
    oss << " (" << obs.detail << ")";
  }
  // Host pressure is evidence only; admission stays with the detectors.
  if (auto mem = Fs::readRootMempressure(Fs::PressureType::FULL)) {
    oss << " host_memory_full_avg10=" << mem->sec_10;
  } else {
    oss << " host_memory_full_avg10=unknown";
  }
  if (auto io = Fs::readRootIopressure(Fs::PressureType::FULL)) {
    oss << " host_io_full_avg10=" << io->sec_10;
  } else {
    oss << " host_io_full_avg10=unknown";
  }
  OLOG << oss.str();

  if (!settled(obs.disposition) && elapsed >= kBoundUnresolvedReport &&
      !record.unresolvedReported) {
    OLOG << "bound kill unresolved: uuid=" << record.killUuid
         << " cgroup=" << record.path.relativePath() << " "
         << BoundKill::describe(record.admission) << " is "
         << toString(obs.disposition) << " " << elapsedS
         << "s after the kill request; the kill is not retried and no other"
         << " victim is selected until it is removed or released";
    record.unresolvedReported = true;
  }

  if (elapsed < kBoundMinObservation && settled(obs.disposition)) {
    return BoundDisposition::OBSERVING;
  }
  return obs.disposition;
}

std::optional<std::string> BaseKillPlugin::boundSelectionBlock(
    OomdContext& /* unused */,
    const std::vector<OomdContext::ConstCgroupContextRef>& candidates) {
  if (boundNow() - boundInitAt_ < kBoundMinObservation) {
    return std::string("started less than ") +
        std::to_string(kBoundMinObservation.count()) +
        "s ago; a kill by a previous oomd may still be under observation";
  }

  if (lastBoundKill_) {
    const auto disposition = observeBoundKill();
    if (!settled(disposition)) {
      return std::string("previous kill ") + lastBoundKill_->killUuid + " of " +
          lastBoundKill_->path.relativePath() + " is " + toString(disposition);
    }
    OLOG << "bound kill settled: uuid=" << lastBoundKill_->killUuid
         << " cgroup=" << lastBoundKill_->path.relativePath() << " "
         << BoundKill::describe(lastBoundKill_->admission) << ": "
         << toString(disposition);
    lastBoundKill_ = std::nullopt;
  }

  // A fresh process knows a kill by an earlier one only through the marker on
  // the killed object, so it must see every object its scope names, not only
  // those that yielded a context: context construction silently drops a
  // cgroup it cannot open. An object that cannot be listed, opened or read is
  // unknown and blocks; only a path that no longer exists counts as removed.
  auto inventory = boundScopeInventory();
  if (!inventory) {
    return std::string("cannot list the bound scope completely: ") +
        inventory.error().what() +
        "; a kill by a previous oomd may be unresolved";
  }
  for (const auto& entry : *inventory) {
    if (!entry.fd) {
      return "cannot open " + entry.path.relativePath() + ": " +
          entry.fd.error().what() +
          "; it is not shown removed, so a kill by a previous oomd may be"
          " unresolved";
    }
    auto marker = getBoundMarker(*entry.fd);
    if (!marker) {
      return "cannot read bound-kill marker on " + entry.path.relativePath() +
          ": " + marker.error().what();
    }
    if (!marker->has_value()) {
      continue;
    }
    auto ino = entry.fd->inode();
    const auto obs =
        observeObject(&*entry.fd, entry.path, ino ? *ino : CgroupContext::Id{0});
    if (!settled(obs.disposition)) {
      std::string who = "admission unreadable";
      if (auto record = readAdmissionRecord(*entry.fd);
          record && record->has_value()) {
        if (auto admission = BoundKill::parseAdmission(**record)) {
          who = BoundKill::describe(*admission);
        }
      }
      return "previously killed " + entry.path.relativePath() + " (uuid " +
          **marker + ", " + who + ") is " + toString(obs.disposition) +
          (obs.detail.empty() ? std::string() : " (" + obs.detail + ")");
    }
  }

  // A marked tree was killed earlier, possibly by a previous oomd process. It
  // blocks new victims until settled, exactly like the in-memory record.
  for (const CgroupContext& candidate : candidates) {
    auto marker = getBoundMarker(candidate.fd());
    if (!marker) {
      return "cannot read bound-kill marker on " +
          candidate.cgroup().relativePath() + ": " + marker.error().what();
    }
    if (!marker->has_value()) {
      continue;
    }
    const auto obs = observeObject(
        &candidate.fd(), candidate.cgroup(), candidate.id().value_or(0));
    if (!settled(obs.disposition)) {
      // Name the interrupted work while its admission is still readable.
      std::string who = "admission unreadable";
      if (auto record = readAdmissionRecord(candidate.fd());
          record && record->has_value()) {
        if (auto admission = BoundKill::parseAdmission(**record)) {
          who = BoundKill::describe(*admission);
        }
      }
      return "previously killed " + candidate.cgroup().relativePath() +
          " (uuid " + **marker + ", " + who + ") is " +
          toString(obs.disposition);
    }
  }
  return std::nullopt;
}

struct ::dirent* BaseKillPlugin::boundReadDirEntry(DIR* dir) const {
  return ::readdir(dir);
}

SystemMaybe<std::optional<std::vector<std::string>>>
BaseKillPlugin::boundListMatching(
    const std::string& dir,
    const std::string& part) const {
  // Errors must keep their origin. Only ENOENT or ENOTDIR from opening the
  // parent itself shows that the parent is absent (nullopt). Once the parent
  // is open, any failure to read its entries leaves the listing incomplete
  // and fails. Entries whose names do not match are not inspected. A matching
  // entry whose type must be looked up and that vanished meanwhile makes the
  // pass unstable, so the parent is listed again; only a pass that completes
  // cleanly is an inventory.
  for (int attempt = 0; attempt < kBoundListAttempts; ++attempt) {
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
      const int err = errno;
      if (err == ENOENT || err == ENOTDIR) {
        return std::optional<std::vector<std::string>>{};
      }
      return SYSTEM_ERROR(err, "cannot open ", dir);
    }
    DIR* d = ::fdopendir(fd);
    if (d == nullptr) {
      const int err = errno;
      ::close(fd);
      return SYSTEM_ERROR(err, "cannot open ", dir);
    }
    OOMD_SCOPE_EXIT {
      ::closedir(d);
    };
    std::vector<std::string> names;
    bool unstable = false;
    while (true) {
      errno = 0;
      struct ::dirent* ent = boundReadDirEntry(d);
      if (ent == nullptr) {
        if (errno != 0) {
          return SYSTEM_ERROR(errno, "cannot list ", dir, " completely");
        }
        break;
      }
      const std::string_view name{ent->d_name};
      if (name == "." || name == "..") {
        continue;
      }
      if (::fnmatch(part.c_str(), ent->d_name, FNM_PERIOD) != 0) {
        continue;
      }
      bool isDir = ent->d_type == DT_DIR;
      if (ent->d_type == DT_UNKNOWN) {
        struct ::stat buf;
        if (::fstatat(::dirfd(d), ent->d_name, &buf, AT_SYMLINK_NOFOLLOW) !=
            0) {
          const int err = errno;
          if (err == ENOENT) {
            unstable = true;
            break;
          }
          return SYSTEM_ERROR(err, "cannot inspect ", dir, "/", ent->d_name);
        }
        isDir = S_ISDIR(buf.st_mode);
      }
      if (isDir) {
        names.emplace_back(ent->d_name);
      }
    }
    if (!unstable) {
      return std::optional<std::vector<std::string>>{std::move(names)};
    }
  }
  return SYSTEM_ERROR(
      EAGAIN, "entries of ", dir, " kept vanishing while it was listed ",
      kBoundListAttempts, " times");
}

SystemMaybe<std::vector<BaseKillPlugin::BoundScopeEntry>>
BaseKillPlugin::boundScopeInventory() const {
  std::vector<BoundScopeEntry> out;
  for (const auto& pattern : cgroups_) {
    // Expand one component at a time. A wildcard component is matched against
    // a complete, error-checked listing of its parent; a listing that fails
    // for any reason but the parent's absence fails the inventory.
    std::vector<std::string> prefixes{""};
    for (const auto& part : pattern.relativePathParts()) {
      if (part.find_first_of("{}\\") != std::string::npos) {
        return SYSTEM_ERROR(
            EINVAL, "unsupported cgroup pattern ", pattern.relativePath());
      }
      std::vector<std::string> next;
      if (part.find_first_of("*?[") == std::string::npos) {
        for (const auto& prefix : prefixes) {
          next.push_back(prefix.empty() ? part : prefix + "/" + part);
        }
      } else {
        for (const auto& prefix : prefixes) {
          const std::string dir =
              CgroupPath(pattern.cgroupFs(), prefix).absolutePath();
          auto names = boundListMatching(dir, part);
          if (!names) {
            return SYSTEM_ERROR(names.error().code().value(), names.error().what());
          }
          // Only opening the parent itself can show that it is absent.
          if (!names->has_value()) {
            continue;
          }
          for (const auto& name : **names) {
            next.push_back(prefix.empty() ? name : prefix + "/" + name);
          }
        }
      }
      prefixes = std::move(next);
    }
    for (const auto& rel : prefixes) {
      CgroupPath path(pattern.cgroupFs(), rel);
      auto fd = Fs::DirFd::open(path.absolutePath());
      if (!fd) {
        const int err = fd.error().code().value();
        // Gone, or not a directory (so not a cgroup): nothing to observe
        if (err == ENOENT || err == ENOTDIR) {
          continue;
        }
      }
      out.push_back(BoundScopeEntry{std::move(path), std::move(fd)});
    }
  }
  return out;
}

std::optional<std::string> BaseKillPlugin::boundEligibilityRefusal(
    const CgroupContext& target) {
  auto verdict = boundEligibility(target);
  if (auto* refusal = std::get_if<std::string>(&verdict)) {
    return std::move(*refusal);
  }
  return std::nullopt;
}

std::variant<std::string, BoundKill::Admission>
BaseKillPlugin::boundEligibility(const CgroupContext& target) {
  const auto& parts = target.cgroup().relativePathParts();
  const std::string leaf = parts.empty() ? std::string() : parts.back();
  const auto report = BoundKill::inspectTree(target.fd(), leaf);
  if (report.verdict != BoundKill::TreeVerdict::ELIGIBLE) {
    return std::string(BoundKill::toString(report.verdict)) + " (" +
        report.detail + ")";
  }
  auto id = target.id();
  if (!id || *id != report.rootId) {
    return "cgroup object identity changed";
  }
  // Membership is fixed only when the workload cannot change the tree: a
  // cgroup its tasks' uid can write (a delegated scope) may gain child
  // groups or member tasks after this inspection. A non-delegated scope
  // owned by the custodian (root) cannot be subdivided or entered by
  // unprivileged tasks, and its tasks cannot leave it.
  if (report.rootOwner != boundCustodianUid()) {
    return "not custodian-owned: cgroup owner uid " +
        std::to_string(report.rootOwner) +
        " could change its membership after inspection";
  }
  if (report.cgroupCount != 1) {
    return "has " + std::to_string(report.cgroupCount - 1) +
        " child cgroup(s); only an undivided scope is eligible";
  }
  auto record = readAdmissionRecord(target.fd());
  if (!record) {
    return std::string("cannot read admission record: ") +
        record.error().what();
  }
  if (!record->has_value()) {
    return "not admitted (no " + boundAdmissionXattr_ + ")";
  }
  auto admission = BoundKill::parseAdmission(**record);
  if (!admission) {
    return "malformed admission record";
  }
  if (admission->cgroupId != report.rootId) {
    return "admission is for cgroup object " +
        std::to_string(admission->cgroupId) + ", not " +
        std::to_string(report.rootId);
  }
  if (!boundOwnerUids_.empty() && !boundOwnerUids_.contains(admission->uid)) {
    return "admitted task uid " + std::to_string(admission->uid) +
        " is not an eligible workload owner";
  }
  if (requiredClassThisRun_ &&
      admission->workClass != requiredClassThisRun_->second) {
    return std::string("class ") + BoundKill::toString(admission->workClass) +
        " is not eligible for detector group '" +
        requiredClassThisRun_->first + "', which needs " +
        BoundKill::toString(requiredClassThisRun_->second);
  }
  // The manager's own record of the running invocation; only the
  // custodian can write it on a custodian-owned cgroup.
  auto invocation = readInvocationId(target.fd());
  if (!invocation) {
    return std::string("cannot read invocation id: ") +
        invocation.error().what();
  }
  if (!invocation->has_value()) {
    return std::string("no manager invocation id on the unit cgroup");
  }
  if (**invocation != admission->invocation) {
    return "unit invocation " + **invocation + " is not the admitted " +
        admission->invocation;
  }
  auto marker = getBoundMarker(target.fd());
  if (!marker) {
    return std::string("cannot read bound-kill marker: ") +
        marker.error().what();
  }
  if (marker->has_value()) {
    return "already killed (uuid " + **marker + ")";
  }
  return std::move(*admission);
}

SystemMaybe<int> BaseKillPlugin::boundKillCgroup(
    const CgroupContext& target,
    const KillUuid& killUuid) {
  const std::string& cgroupPath = target.cgroup().absolutePath();

  // The selection gate clears a settled record, so any record left here is
  // a kill whose disposition is not established. This also covers paths
  // that resume a kill cycle without passing the selection gate.
  if (lastBoundKill_) {
    return SYSTEM_ERROR(
        EBUSY,
        "bound kill refused: previous kill ",
        lastBoundKill_->killUuid,
        " is not settled");
  }

  // Revalidate the whole binding through the descriptor opened at selection,
  // immediately before acting. A path or PID reused by other work cannot be
  // reached from this descriptor.
  auto verdict = boundEligibility(target);
  if (auto* refusal = std::get_if<std::string>(&verdict)) {
    return SYSTEM_ERROR(EPERM, "bound kill refused: ", *refusal);
  }
  const auto& admission = std::get<BoundKill::Admission>(verdict);
  auto populated = Fs::readIsPopulatedAt(target.fd());
  if (!populated) {
    return SYSTEM_ERROR(
        populated.error(), "bound kill refused: population unknown");
  }
  if (!*populated) {
    return 0;
  }
  if (dumpMemoryStat(target)) {
    OLOG << "Failed to open " << cgroupPath << "/memory.stat";
  }
  auto procsBeforeKill = Fs::readPidsCurrentAt(target.fd());

  if (auto marked = setBoundMarker(target.fd(), killUuid); !marked) {
    return SYSTEM_ERROR(
        marked.error(), "bound kill refused: cannot record kill marker");
  }

  OLOG << "bound kill: writing cgroup.kill for " << cgroupPath
       << " uuid=" << killUuid << " " << BoundKill::describe(admission)
       << " (no freeze, no per-PID signals)";
  boundActuated_ = admission;
  if (auto killed = Fs::writeKillAt(target.fd()); !killed) {
    // The kernel rejects a cgroup.kill write before signalling any task, so a
    // failed write had no effect; withdraw the marker so the tree is not
    // mistaken for one already acted on.
    boundActuated_ = std::nullopt;
    if (auto cleared = clearBoundMarker(target.fd()); !cleared) {
      OLOG << "bound kill: could not withdraw marker on " << cgroupPath << ": "
           << cleared.error().what();
    }
    return SYSTEM_ERROR(killed.error(), "bound kill: cgroup.kill write failed");
  }

  if (!procsBeforeKill || *procsBeforeKill <= 0) {
    // Placeholder when the task count is unavailable
    return 1;
  }
  return static_cast<int>(*procsBeforeKill);
}

} // namespace Oomd
