/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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
constexpr size_t HEADER_SIZE = sizeof(uint32_t);
constexpr size_t HALF_DIVISOR = 2;
constexpr size_t MAX_TAG_LEN = 32;
constexpr size_t MAX_STR_LEN = 256;
constexpr unsigned int MAX_DOMAIN = 0xD0FFFFF;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr LogType TYPES[] = { LOG_APP, LOG_INIT, LOG_CORE, LOG_KMSG };
constexpr size_t LEVEL_COUNT = sizeof(LEVELS) / sizeof(LEVELS[0]);
constexpr size_t TYPE_COUNT = sizeof(TYPES) / sizeof(TYPES[0]);

std::string GetString(const uint8_t *data, size_t size, size_t maxLen)
{
    size_t len = (size < maxLen) ? size : maxLen;
    return std::string(reinterpret_cast<const char *>(data), len);
}

void HiLogBasePrintFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < HEADER_SIZE) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    const uint8_t *payload = data + HEADER_SIZE;
    size_t payloadSize = size - HEADER_SIZE;
    size_t halfSize = payloadSize / HALF_DIVISOR;
    LogType type = TYPES[idx % TYPE_COUNT];
    LogLevel level = LEVELS[idx % LEVEL_COUNT];
    unsigned int domain = idx % MAX_DOMAIN;
    std::string tag = GetString(payload, halfSize, MAX_TAG_LEN);
    std::string msg = GetString(payload + halfSize, payloadSize - halfSize, MAX_STR_LEN);
    HiLogBasePrint(type, level, domain, tag.c_str(), "%s", msg.c_str());
}

void HiLogBaseIsLoggableFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < HEADER_SIZE) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogLevel level = LEVELS[idx % LEVEL_COUNT];
    unsigned int domain = idx % MAX_DOMAIN;
    std::string tag = GetString(data + HEADER_SIZE, size - HEADER_SIZE, MAX_TAG_LEN);
    (void)HiLogBaseIsLoggable(domain, tag.c_str(), level);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogBasePrintFuzzTest(data, size);
    OHOS::HiLogBaseIsLoggableFuzzTest(data, size);
    return 0;
}
