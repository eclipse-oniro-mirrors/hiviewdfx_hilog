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

#include "hilogprint_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "hilog/log.h"

namespace OHOS {
namespace {
constexpr size_t HEADER_SIZE = sizeof(uint32_t);
constexpr size_t HALF_DIVISOR = 2;
constexpr size_t MAX_STRING_LEN = 256;
constexpr unsigned int MAX_APP_DOMAIN = 0xFFFF;
constexpr LogType LOG_TYPES[] = { LOG_APP };
constexpr LogLevel LOG_LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr size_t LOG_TYPE_COUNT = sizeof(LOG_TYPES) / sizeof(LOG_TYPES[0]);
constexpr size_t LOG_LEVEL_COUNT = sizeof(LOG_LEVELS) / sizeof(LOG_LEVELS[0]);

std::string GetStringFromData(const uint8_t *data, size_t size, size_t maxLen)
{
    size_t len = (size < maxLen) ? size : maxLen;
    return std::string(reinterpret_cast<const char *>(data), len);
}

void HiLogPrintFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < HEADER_SIZE) {
        return;
    }

    uint32_t index = *reinterpret_cast<const uint32_t *>(data);
    data += HEADER_SIZE;
    size -= HEADER_SIZE;

    LogType type = LOG_TYPES[index % LOG_TYPE_COUNT];
    LogLevel level = LOG_LEVELS[index % LOG_LEVEL_COUNT];
    unsigned int domain = index % MAX_APP_DOMAIN;

    size_t halfSize = size / HALF_DIVISOR;
    std::string tag = GetStringFromData(data, halfSize, MAX_STRING_LEN);
    std::string fmt = GetStringFromData(data + halfSize, size - halfSize, MAX_STRING_LEN);

    HiLogPrint(type, level, domain, tag.c_str(), "%{public}s", fmt.c_str());
}

void HiLogIsLoggableFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < HEADER_SIZE) {
        return;
    }

    uint32_t index = *reinterpret_cast<const uint32_t *>(data);
    data += HEADER_SIZE;
    size -= HEADER_SIZE;

    unsigned int domain = index % MAX_APP_DOMAIN;
    LogLevel level = LOG_LEVELS[index % LOG_LEVEL_COUNT];
    std::string tag = GetStringFromData(data, size, MAX_STRING_LEN);

    (void)HiLogIsLoggable(domain, tag.c_str(), level);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogPrintFuzzTest(data, size);
    OHOS::HiLogIsLoggableFuzzTest(data, size);
    return 0;
}