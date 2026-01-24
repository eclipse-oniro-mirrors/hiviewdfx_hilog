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

#include "hilogndk_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstdarg>
#include <string>

#include "hilog/log.h"

namespace OHOS {
namespace {
constexpr size_t MAX_STR_LEN = 256;
constexpr unsigned int FUZZ_DOMAIN = 0x0001;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
} // namespace

static std::string GetString(const uint8_t *data, size_t size, size_t maxLen)
{
    size_t len = (size < maxLen) ? size : maxLen;
    return std::string(reinterpret_cast<const char *>(data), len);
}

void HiLogPrintFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < 4) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogLevel level = LEVELS[idx % 5];
    std::string msg = GetString(data + 4, size - 4, MAX_STR_LEN);
    HiLogPrint(LOG_APP, level, FUZZ_DOMAIN, "FUZZ_TEST", "%{public}s", msg.c_str());
}

void HiLogIsLoggableFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < 4) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogLevel level = LEVELS[idx % 5];
    unsigned int domain = idx % 0xFFFF;
    std::string tag = GetString(data + 4, size - 4, 32);
    (void)HiLogIsLoggable(domain, tag.c_str(), level);
}

void GetLastFatalMessageFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
    (void)GetLastFatalMessage();
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogPrintFuzzTest(data, size);
    OHOS::HiLogIsLoggableFuzzTest(data, size);
    OHOS::GetLastFatalMessageFuzzTest(data, size);
    return 0;
}

