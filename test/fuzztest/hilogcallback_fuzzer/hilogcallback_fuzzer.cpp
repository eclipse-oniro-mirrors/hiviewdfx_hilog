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

#include "hilogcallback_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "hilog/log.h"

namespace OHOS {
namespace {
void TestLogCallback(const LogType type, const LogLevel level,
    const unsigned int domain, const char *tag, const char *msg)
{
    // Empty callback for fuzz testing
}
} // namespace

void SetCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    uint8_t choice = data[0] % 3;
    if (choice == 0) {
        LOG_SetCallback(nullptr);
    } else if (choice == 1) {
        LOG_SetCallback(TestLogCallback);
    } else {
        LOG_SetCallback(TestLogCallback);
        LOG_SetCallback(nullptr);
    }
}

void SetMinLogLevelFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    LogLevel level = static_cast<LogLevel>(data[0] % LOG_LEVEL_MAX);
    HiLogSetAppMinLogLevel(level);
}

void SetLogLevelFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < 2) {
        return;
    }

    LogLevel level = static_cast<LogLevel>(data[0] % LOG_LEVEL_MAX);
    PreferStrategy prefer = static_cast<PreferStrategy>(data[1] % 3);
    HiLogSetAppLogLevel(level, prefer);
}
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::SetCallbackFuzzTest(data, size);
    OHOS::SetMinLogLevelFuzzTest(data, size);
    OHOS::SetLogLevelFuzzTest(data, size);
    return 0;
}

