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

#include "oomd/plugins/PressureAbove.h"

#include <time.h>

#include <iomanip>
#include <string>

#include "oomd/Log.h"
#include "oomd/PluginRegistry.h"
#include "oomd/util/ScopeGuard.h"

namespace Oomd {

REGISTER_PLUGIN(pressure_above, PressureAbove::create);

int PressureAbove::init(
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

  argParser_.addArgument("resource", resource_, true);
  argParser_.addArgument("threshold", threshold_, true);
  argParser_.addArgument("duration", duration_, true);
  argParser_.addArgumentCustom(
      "max_sample_gap", max_sample_gap_, PluginArgParser::parseUnsignedInt);

  if (!argParser_.parse(args)) {
    return 1;
  }

  // Success
  return 0;
}

std::chrono::steady_clock::time_point PressureAbove::steadyNow() const {
  return std::chrono::steady_clock::now();
}

std::chrono::nanoseconds PressureAbove::boottimeNow() const {
  struct timespec ts;
  if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
    // Without a boot clock the gap is unknown; report a time so far ahead
    // that any configured gap bound restarts the window.
    return std::chrono::nanoseconds::max();
  }
  return std::chrono::seconds(ts.tv_sec) + std::chrono::nanoseconds(ts.tv_nsec);
}

Engine::PluginRet PressureAbove::run(OomdContext& ctx) {
  using std::chrono::steady_clock;

  ResourcePressure current_pressure;
  int64_t current_memory_usage = 0;
  bool unreadable = false;

  for (const CgroupContext& cgroup_ctx :
       ctx.addToCacheAndGet(cgroups_, ruleset_cgroups_)) {
    ResourcePressure rp;
    std::optional<ResourcePressure> sample;
    switch (resource_) {
      case ResourceType::IO:
        sample = cgroup_ctx.io_pressure();
        break;
      case ResourceType::MEMORY:
        sample = cgroup_ctx.mem_pressure();
        break;
        // No default to catch new additions in ResourceType
    }
    if (sample) {
      rp = *sample;
    } else {
      unreadable = true;
    }

    // Do a weighted comparison (we care more about 10s, then 60s, then 300s)
    if (rp.sec_10 * 3 + rp.sec_60 * 2 + rp.sec_300 >
        current_pressure.sec_10 * 3 + current_pressure.sec_60 * 2 +
            current_pressure.sec_300) {
      current_pressure = rp;
      current_memory_usage = cgroup_ctx.current_usage().value_or(0);
    }
  }

  OOMD_SCOPE_EXIT {
    last_pressure_ = current_pressure;
  };

  const auto now = steadyNow();

  if (max_sample_gap_ > 0) {
    // A sustained-pressure window must be observed continuously. An
    // unreadable sample, or a gap longer than max_sample_gap_ (including a
    // suspend), leaves the interval unknown, so the window restarts.
    const auto boottime = boottimeNow();
    const auto previous = last_sample_boottime_;
    last_sample_boottime_ = boottime;
    if (unreadable) {
      if (hit_thres_at_ != steady_clock::time_point()) {
        OLOG << "pressure sample unreadable; restarting the sustained window";
      }
      hit_thres_at_ = steady_clock::time_point();
      return Engine::PluginRet::STOP;
    }
    if (previous &&
        (boottime == std::chrono::nanoseconds::max() ||
         boottime - *previous > std::chrono::seconds(max_sample_gap_))) {
      if (hit_thres_at_ != steady_clock::time_point()) {
        OLOG << "pressure sample gap exceeds " << max_sample_gap_
             << "s; restarting the sustained window";
      }
      hit_thres_at_ = steady_clock::time_point();
    }
  }

  // Check if the 10s pressure is above threshold_ for duration_
  if (current_pressure.sec_10 > threshold_) {
    if (hit_thres_at_ == steady_clock::time_point()) {
      hit_thres_at_ = now;
    }

    const auto diff =
        std::chrono::duration_cast<std::chrono::seconds>(now - hit_thres_at_)
            .count();

    if (diff >= duration_) {
      std::ostringstream oss;
      oss << std::setprecision(2) << std::fixed;
      oss << "10s pressure " << current_pressure.sec_10
          << " is over the threshold of " << threshold_ << " for " << duration_
          << " seconds , total usage is " << current_memory_usage / 1024 / 1024
          << "MB";
      OLOG << oss.str();

      return Engine::PluginRet::CONTINUE;
    }
  } else {
    hit_thres_at_ = steady_clock::time_point();
  }

  return Engine::PluginRet::STOP;
}

} // namespace Oomd
