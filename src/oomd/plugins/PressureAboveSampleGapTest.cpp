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

// Tests for pressure_above boundaries and its `max_sample_gap` option, with
// both clocks faked.

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include "oomd/OomdContext.h"
#include "oomd/PluginConstructionContext.h"
#include "oomd/plugins/PressureAbove.h"
#include "oomd/util/Fixture.h"
#include "oomd/util/TestHelper.h"

using namespace Oomd;
using namespace testing;
using std::chrono::seconds;
using F = Fixture;

namespace Oomd {

class FakeClockPressureAbove : public PressureAbove {
 public:
  std::chrono::steady_clock::time_point steadyNow() const override {
    return std::chrono::steady_clock::time_point(steady);
  }
  std::chrono::nanoseconds boottimeNow() const override {
    return boot;
  }
  void advance(seconds s) {
    steady += s;
    boot += s;
  }

  std::chrono::steady_clock::duration steady{seconds(1000)};
  std::chrono::nanoseconds boot{seconds(5000)};
};

} // namespace Oomd

// pressure_above: strict thresholds, continuous duration and sample validity

class PressureAboveBoundaryTest : public ::testing::Test {
 protected:
  using CgroupData = TestHelper::CgroupData;
  void SetUp() override {
    tempdir_ = F::mkdtempChecked();
    F::materialize(F::makeDir(tempdir_, {F::makeDir("host")}));
  }
  void TearDown() override {
    F::rmrChecked(tempdir_);
  }

  std::unique_ptr<FakeClockPressureAbove> make(
      const std::string& resource,
      int threshold,
      int duration,
      std::optional<int> gap = std::nullopt) {
    auto plugin = std::make_unique<FakeClockPressureAbove>();
    Engine::PluginArgs args{
        {"cgroup", "host"},
        {"resource", resource},
        {"threshold", std::to_string(threshold)},
        {"duration", std::to_string(duration)}};
    if (gap) {
      args["max_sample_gap"] = std::to_string(*gap);
    }
    EXPECT_EQ(
        plugin->init(std::move(args), PluginConstructionContext(tempdir_)), 0);
    return plugin;
  }

  // Feed one sample of FULL avg10 for the resource; nullopt is unreadable.
  Engine::PluginRet sample(
      FakeClockPressureAbove& plugin,
      const std::string& resource,
      std::optional<float> avg10) {
    ctx_.refresh();
    CgroupData data;
    if (avg10) {
      ResourcePressure rp{.sec_10 = *avg10, .sec_60 = 0, .sec_300 = 0};
      if (resource == "memory") {
        data.mem_pressure = rp;
      } else {
        data.io_pressure = rp;
      }
      TestHelper::setCgroupData(ctx_, CgroupPath(tempdir_, "host"), data);
    } else {
      TestHelper::setCgroupData(ctx_, CgroupPath(tempdir_, "host"), data);
      TestHelper::dropDirFd(ctx_, CgroupPath(tempdir_, "host"));
    }
    return plugin.run(ctx_);
  }

  // Samples every @param step seconds for @param total seconds; returns the
  // elapsed second of the first CONTINUE, or nullopt.
  std::optional<int> firstFire(
      FakeClockPressureAbove& plugin,
      const std::string& resource,
      float avg10,
      int total,
      int step = 5) {
    for (int t = 0; t <= total; t += step) {
      if (t > 0) {
        plugin.advance(seconds(step));
      }
      if (sample(plugin, resource, avg10) == Engine::PluginRet::CONTINUE) {
        return t;
      }
    }
    return std::nullopt;
  }

  std::string tempdir_;
  OomdContext ctx_;
};

TEST_F(PressureAboveBoundaryTest, MemoryThresholdIsStrict) {
  auto plugin = make("memory", 80, 30);
  EXPECT_EQ(firstFire(*plugin, "memory", 80.0, 300), std::nullopt);
}

TEST_F(PressureAboveBoundaryTest, MemoryNeedsThirtyContinuousSeconds) {
  auto plugin = make("memory", 80, 30);
  EXPECT_EQ(firstFire(*plugin, "memory", 81.0, 29, 1), std::nullopt);
  plugin->advance(seconds(1));
  EXPECT_EQ(sample(*plugin, "memory", 81.0), Engine::PluginRet::CONTINUE);
}

TEST_F(PressureAboveBoundaryTest, MemoryEightyFiveAdmitsAtThirtySeconds) {
  auto plugin = make("memory", 80, 30);
  EXPECT_EQ(firstFire(*plugin, "memory", 85.0, 120), 30);
}

TEST_F(PressureAboveBoundaryTest, IoThresholdAndSixtySeconds) {
  auto strict = make("io", 90, 60);
  EXPECT_EQ(firstFire(*strict, "io", 90.0, 300), std::nullopt);
  auto io = make("io", 90, 60);
  EXPECT_EQ(firstFire(*io, "io", 91.0, 59, 1), std::nullopt);
  io->advance(seconds(1));
  EXPECT_EQ(sample(*io, "io", 91.0), Engine::PluginRet::CONTINUE);
}

TEST_F(PressureAboveBoundaryTest, DipRestartsWindow) {
  auto plugin = make("memory", 80, 30);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 25), std::nullopt);
  plugin->advance(seconds(5));
  EXPECT_EQ(sample(*plugin, "memory", 79.0), Engine::PluginRet::STOP);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 120), 30);
}

TEST_F(PressureAboveBoundaryTest, SampleGapRestartsWindowWhenBounded) {
  auto plugin = make("memory", 80, 30, 15);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 10), std::nullopt);
  // The engine stalls for 30s: continuity across the gap is not observed.
  plugin->advance(seconds(30));
  EXPECT_EQ(sample(*plugin, "memory", 95.0), Engine::PluginRet::STOP);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 120), 30);
}

TEST_F(PressureAboveBoundaryTest, UpstreamDefaultBridgesSampleGap) {
  auto plugin = make("memory", 80, 30);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 10), std::nullopt);
  plugin->advance(seconds(30));
  EXPECT_EQ(sample(*plugin, "memory", 95.0), Engine::PluginRet::CONTINUE);
}

TEST_F(PressureAboveBoundaryTest, SuspendRestartsWindow) {
  auto plugin = make("memory", 80, 30, 15);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 25), std::nullopt);
  // Monotonic time barely moves across a suspend; boot time does.
  plugin->steady += seconds(5);
  plugin->boot += seconds(600);
  EXPECT_EQ(sample(*plugin, "memory", 95.0), Engine::PluginRet::STOP);
}

TEST_F(PressureAboveBoundaryTest, UnreadableSampleIsUnknownNotZero) {
  auto plugin = make("memory", 80, 30, 15);
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 25), std::nullopt);
  plugin->advance(seconds(5));
  EXPECT_EQ(sample(*plugin, "memory", std::nullopt), Engine::PluginRet::STOP);
  // The window restarts from the next readable sample.
  EXPECT_EQ(firstFire(*plugin, "memory", 95.0, 120), 30);
}
