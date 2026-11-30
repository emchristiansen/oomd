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

#include "oomd/plugins/BoundCgroupKill.h"

#include <sys/stat.h>

#include <array>
#include <cctype>
#include <charconv>
#include <optional>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "oomd/util/Util.h"

namespace Oomd {
namespace BoundKill {

const char* toString(TreeVerdict verdict) {
  switch (verdict) {
    case TreeVerdict::ELIGIBLE:
      return "eligible";
    case TreeVerdict::UNTYPED_ROOT:
      return "untyped root";
    case TreeVerdict::NESTED_UNIT:
      return "nested unit";
    case TreeVerdict::FOREIGN_OWNER:
      return "foreign owner";
    case TreeVerdict::TOO_LARGE:
      return "too large";
    case TreeVerdict::UNREADABLE:
      return "unreadable";
  }
  __builtin_unreachable();
}

bool isUnitCgroupName(const std::string& name) {
  static constexpr std::array<const char*, 11> kUnitSuffixes = {
      ".service",
      ".scope",
      ".slice",
      ".socket",
      ".mount",
      ".automount",
      ".swap",
      ".target",
      ".device",
      ".path",
      ".timer"};
  for (const char* suffix : kUnitSuffixes) {
    const std::string s(suffix);
    if (name.size() > s.size() && name.ends_with(s)) {
      return true;
    }
  }
  return false;
}

namespace {
std::optional<struct ::stat> statFd(const Fs::DirFd& fd) {
  struct ::stat buf;
  if (::fstat(fd.fd(), &buf) != 0) {
    return std::nullopt;
  }
  return buf;
}

TreeReport refuse(TreeReport report, TreeVerdict verdict, std::string detail) {
  report.verdict = verdict;
  report.detail = std::move(detail);
  return report;
}
} // namespace

TreeReport inspectTree(const Fs::DirFd& root, const std::string& rootName) {
  TreeReport report;

  auto rootStat = statFd(root);
  if (!rootStat) {
    return refuse(report, TreeVerdict::UNREADABLE, "cannot stat root");
  }
  report.rootId = static_cast<uint64_t>(rootStat->st_ino);
  report.rootOwner = rootStat->st_uid;

  if (!rootName.ends_with(".service") ||
      rootName.size() == std::string(".service").size()) {
    return refuse(report, TreeVerdict::UNTYPED_ROOT, rootName);
  }

  // Depth-first walk. Each entry owns the descriptor for one cgroup directory,
  // opened relative to its parent's descriptor.
  struct Pending {
    Fs::DirFd fd;
    std::string relPath;
    size_t depth;
  };
  std::vector<Pending> stack;
  {
    auto self = root.openChildDir(".");
    if (!self) {
      return refuse(report, TreeVerdict::UNREADABLE, "cannot reopen root");
    }
    stack.push_back(Pending{std::move(*self), rootName, 0});
  }

  while (!stack.empty()) {
    Pending node = std::move(stack.back());
    stack.pop_back();
    ++report.cgroupCount;
    if (report.cgroupCount > kMaxTreeCgroups) {
      return refuse(report, TreeVerdict::TOO_LARGE, "more than cgroup bound");
    }

    auto ents = Fs::readDirAt(node.fd, Fs::DirEntFlags::DE_DIR);
    if (!ents) {
      return refuse(
          report, TreeVerdict::UNREADABLE, "cannot list " + node.relPath);
    }
    for (const auto& child : ents->dirs) {
      const std::string childPath = node.relPath + "/" + child;
      if (isUnitCgroupName(child)) {
        return refuse(report, TreeVerdict::NESTED_UNIT, childPath);
      }
      if (node.depth + 1 > kMaxTreeDepth) {
        return refuse(report, TreeVerdict::TOO_LARGE, "deeper than bound");
      }
      auto childFd = node.fd.openChildDir(child);
      if (!childFd) {
        return refuse(
            report, TreeVerdict::UNREADABLE, "cannot open " + childPath);
      }
      auto childStat = statFd(*childFd);
      if (!childStat) {
        return refuse(
            report, TreeVerdict::UNREADABLE, "cannot stat " + childPath);
      }
      if (childStat->st_uid != report.rootOwner) {
        return refuse(report, TreeVerdict::FOREIGN_OWNER, childPath);
      }
      stack.push_back(Pending{std::move(*childFd), childPath, node.depth + 1});
    }
  }

  report.verdict = TreeVerdict::ELIGIBLE;
  return report;
}

namespace {
template <typename T>
std::optional<T> parseDecimal(const std::string& str) {
  if (str.empty() || !std::isdigit(static_cast<unsigned char>(str[0]))) {
    return std::nullopt;
  }
  T value{};
  auto [ptr, ec] = std::from_chars(str.data(), str.data() + str.size(), value);
  if (ec != std::errc() || ptr != str.data() + str.size()) {
    return std::nullopt;
  }
  return value;
}
} // namespace

bool isInvocationId(const std::string& str) {
  if (str.size() != 32) {
    return false;
  }
  for (char c : str) {
    if (!std::isxdigit(static_cast<unsigned char>(c)) ||
        std::isupper(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

bool isValidOwnerRef(const std::string& owner) {
  if (owner.empty()) {
    return false;
  }
  for (char c : owner) {
    if (std::isspace(static_cast<unsigned char>(c)) ||
        !std::isprint(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

bool isPolicyId(const std::string& str) {
  static constexpr std::string_view kNixBase32 =
      "0123456789abcdfghijklmnpqrsvwxyz";
  if (str.size() != 32) {
    return false;
  }
  for (char c : str) {
    if (kNixBase32.find(c) == std::string_view::npos) {
      return false;
    }
  }
  return true;
}

bool isProfileName(const std::string& str) {
  if (str.empty() || str.size() > 64 || str[0] == '-') {
    return false;
  }
  for (char c : str) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
      return false;
    }
  }
  return true;
}

const char* toString(WorkClass workClass) {
  switch (workClass) {
    case WorkClass::GENERAL:
      return "general";
    case WorkClass::IO_PRODUCER:
      return "io-producer";
  }
  return "unknown";
}

std::optional<WorkClass> parseWorkClass(const std::string& str) {
  if (str == "general") {
    return WorkClass::GENERAL;
  }
  if (str == "io-producer") {
    return WorkClass::IO_PRODUCER;
  }
  return std::nullopt;
}

std::string describe(const Admission& admission) {
  return "owner=" + admission.owner +
      " cgroup_id=" + std::to_string(admission.cgroupId) +
      " task_uid=" + std::to_string(admission.uid) +
      " invocation=" + admission.invocation +
      " class=" + toString(admission.workClass) +
      " policy=" + admission.policy + " profile=" + admission.profile;
}

std::string formatAdmission(const Admission& admission) {
  return "v2 cgroup_id=" + std::to_string(admission.cgroupId) +
      " uid=" + std::to_string(admission.uid) +
      " invocation=" + admission.invocation + " owner=" + admission.owner +
      " class=" + toString(admission.workClass) +
      " policy=" + admission.policy + " profile=" + admission.profile;
}

std::optional<Admission> parseAdmission(const std::string& record) {
  const auto toks = Util::split(record, ' ');
  if (toks.empty() || toks[0] != "v2") {
    return std::nullopt;
  }
  Admission admission;
  std::unordered_set<std::string> seen;
  for (size_t i = 1; i < toks.size(); ++i) {
    const auto& tok = toks[i];
    const auto eq = tok.find('=');
    if (tok.empty() || eq == std::string::npos) {
      return std::nullopt;
    }
    const std::string key = tok.substr(0, eq);
    const std::string value = tok.substr(eq + 1);
    if (!seen.insert(key).second || value.empty()) {
      return std::nullopt;
    }
    if (key == "cgroup_id") {
      auto id = parseDecimal<uint64_t>(value);
      if (!id || *id == 0) {
        return std::nullopt;
      }
      admission.cgroupId = *id;
    } else if (key == "uid") {
      auto uid = parseDecimal<uid_t>(value);
      if (!uid) {
        return std::nullopt;
      }
      admission.uid = *uid;
    } else if (key == "invocation") {
      if (!isInvocationId(value)) {
        return std::nullopt;
      }
      admission.invocation = value;
    } else if (key == "owner") {
      if (!isValidOwnerRef(value)) {
        return std::nullopt;
      }
      admission.owner = value;
    } else if (key == "class") {
      auto workClass = parseWorkClass(value);
      if (!workClass) {
        return std::nullopt;
      }
      admission.workClass = *workClass;
    } else if (key == "policy") {
      if (!isPolicyId(value)) {
        return std::nullopt;
      }
      admission.policy = value;
    } else if (key == "profile") {
      if (!isProfileName(value)) {
        return std::nullopt;
      }
      admission.profile = value;
    } else {
      return std::nullopt;
    }
  }
  if (seen.size() != 7) {
    return std::nullopt;
  }
  return admission;
}

} // namespace BoundKill
} // namespace Oomd
