/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "hilogbase_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "hilog_base/log_base.h"

namespace OHOS {
namespace {
constexpr size_t MAX_STR_LEN = 256;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr LogType TYPES[] = { LOG_APP, LOG_INIT, LOG_CORE, LOG_KMSG };
} // namespace

static std::string GetString(const uint8_t *data, size_t size, size_t maxLen)
{
    size_t len = (size < maxLen) ? size : maxLen;
    return std::string(reinterpret_cast<const char *>(data), len);
}

void HiLogBasePrintFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < 4) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogType type = TYPES[idx % 4];
    LogLevel level = LEVELS[idx % 5];
    unsigned int domain = idx % 0xD0FFFFF;
    std::string tag = GetString(data + 4, size / 2 - 2, 32);
    std::string msg = GetString(data + size / 2, size - size / 2, MAX_STR_LEN);
    HiLogBasePrint(type, level, domain, tag.c_str(), "%s", msg.c_str());
}

void HiLogBaseIsLoggableFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < 4) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogLevel level = LEVELS[idx % 5];
    unsigned int domain = idx % 0xD0FFFFF;
    std::string tag = GetString(data + 4, size - 4, 32);
    (void)HiLogBaseIsLoggable(domain, tag.c_str(), level);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogBasePrintFuzzTest(data, size);
    OHOS::HiLogBaseIsLoggableFuzzTest(data, size);
    return 0;
}

