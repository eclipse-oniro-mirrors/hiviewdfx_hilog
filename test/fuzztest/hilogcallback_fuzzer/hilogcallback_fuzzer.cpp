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

#include "hilog/log.h"

namespace OHOS {
namespace {
constexpr size_t MIN_LOG_LEVEL_DATA_SIZE = 2;
constexpr uint8_t CALLBACK_CHOICE_COUNT = 3;
constexpr uint8_t PREFER_STRATEGY_COUNT = 3;
constexpr uint8_t CHOICE_SET_NULL = 0;
constexpr uint8_t CHOICE_SET_CALLBACK = 1;

void TestLogCallback(const LogType type, const LogLevel level,
    const unsigned int domain, const char *tag, const char *msg)
{
    (void)type;
    (void)level;
    (void)domain;
    (void)tag;
    (void)msg;
}

void SetCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }

    uint8_t choice = data[0] % CALLBACK_CHOICE_COUNT;
    if (choice == CHOICE_SET_NULL) {
        LOG_SetCallback(nullptr);
    } else if (choice == CHOICE_SET_CALLBACK) {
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
    if (data == nullptr || size < MIN_LOG_LEVEL_DATA_SIZE) {
        return;
    }

    LogLevel level = static_cast<LogLevel>(data[0] % LOG_LEVEL_MAX);
    PreferStrategy prefer = static_cast<PreferStrategy>(data[1] % PREFER_STRATEGY_COUNT);
    HiLogSetAppLogLevel(level, prefer);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::SetCallbackFuzzTest(data, size);
    OHOS::SetMinLogLevelFuzzTest(data, size);
    OHOS::SetLogLevelFuzzTest(data, size);
    return 0;
}