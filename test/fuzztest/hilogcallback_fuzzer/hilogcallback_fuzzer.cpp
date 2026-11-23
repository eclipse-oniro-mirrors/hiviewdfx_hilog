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
constexpr size_t HEADER_SIZE = sizeof(uint32_t);
constexpr size_t MAX_STR_LEN = 128;
constexpr unsigned int CALLBACK_DOMAIN = 0xD002D00;
constexpr uint8_t CALLBACK_CHOICE_COUNT = 3;
constexpr uint8_t CHOICE_SET_NULL = 0;
constexpr uint8_t CHOICE_SET_CALLBACK = 1;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr size_t LEVEL_COUNT = sizeof(LEVELS) / sizeof(LEVELS[0]);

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

void TriggerCallbackFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < HEADER_SIZE) {
        return;
    }
    uint32_t idx = *reinterpret_cast<const uint32_t *>(data);
    LogLevel level = LEVELS[idx % LEVEL_COUNT];
    size_t payloadSize = size - HEADER_SIZE;
    size_t len = (payloadSize < MAX_STR_LEN) ? payloadSize : MAX_STR_LEN;
    std::string msg(reinterpret_cast<const char *>(data + HEADER_SIZE), len);
    LOG_SetCallback(TestLogCallback);
    (void)HiLogIsLoggable(CALLBACK_DOMAIN, "CALLBACK_FUZZ", level);
    (void)HiLogPrint(LOG_CORE, level, CALLBACK_DOMAIN, "CALLBACK_FUZZ", "%{public}s", msg.c_str());
    LOG_SetCallback(nullptr);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::SetCallbackFuzzTest(data, size);
    OHOS::TriggerCallbackFuzzTest(data, size);
    return 0;
}