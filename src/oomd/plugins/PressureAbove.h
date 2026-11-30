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

#include <chrono>
#include <optional>
#include <unordered_set>

#include "oomd/engine/BasePlugin.h"

namespace Oomd {

class PressureAbove : public Oomd::Engine::BasePlugin {
 public:
  int init(
      const Engine::PluginArgs& args,
      const PluginConstructionContext& context) override;

  Engine::PluginRet run(OomdContext& /* unused */) override;

  static PressureAbove* create() {
    return new PressureAbove();
  }

  ~PressureAbove() = default;

 protected:
  // Override points for tests to control the clocks
  virtual std::chrono::steady_clock::time_point steadyNow() const;
  // CLOCK_BOOTTIME, which also advances while the host is suspended
  virtual std::chrono::nanoseconds boottimeNow() const;

 private:
  std::unordered_set<CgroupPath> cgroups_;
  std::unordered_set<CgroupPath> ruleset_cgroups_;
  ResourceType resource_;
  // Initialized to bogus values; init() will crash oomd if non-0 return
  int threshold_;
  int duration_;
  // 0 keeps upstream behaviour: any gap between samples is bridged
  int max_sample_gap_{0};

  ResourcePressure last_pressure_{100, 100, 100};
  std::chrono::steady_clock::time_point hit_thres_at_{};
  std::optional<std::chrono::nanoseconds> last_sample_boottime_{};
};

} // namespace Oomd
