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

#include "hilogcallback_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "hilog/log.h"

namespace OHOS {
namespace {
struct CallbackRecord {
    uint32_t primaryCount;
    uint32_t secondaryCount;
    unsigned int lastDomain;
    LogLevel lastLevel;
    LogType lastType;
    size_t lastTagLen;
    size_t lastMsgLen;
};

constexpr size_t STEP_BYTES = 2;
constexpr size_t MAX_STEPS = 32;
constexpr size_t MAX_CHECK_LEN = 256;
constexpr unsigned int APP_DOMAIN_BASE = 0x0001;
constexpr unsigned int APP_DOMAIN_SPAN = 0xFFFF;
constexpr unsigned int CORE_DOMAIN_BASE = 0xD002D00;
constexpr uint8_t OP_COUNT = 6;
constexpr uint8_t OP_SET_PRIMARY = 0;
constexpr uint8_t OP_SET_SECONDARY = 1;
constexpr uint8_t OP_CLEAR_CALLBACK = 2;
constexpr uint8_t OP_SET_MIN_LEVEL = 3;
constexpr uint8_t OP_SET_PREFER_LEVEL = 4;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr LogType TYPES[] = { LOG_APP, LOG_INIT, LOG_CORE, LOG_ONLY_PRERELEASE };
constexpr PreferStrategy STRATEGIES[] = { UNSET_LOGLEVEL, PREFER_CLOSE_LOG, PREFER_OPEN_LOG };
constexpr size_t LEVEL_COUNT = sizeof(LEVELS) / sizeof(LEVELS[0]);
constexpr size_t TYPE_COUNT = sizeof(TYPES) / sizeof(TYPES[0]);
constexpr size_t STRATEGY_COUNT = sizeof(STRATEGIES) / sizeof(STRATEGIES[0]);

CallbackRecord g_record = {0, 0, 0, LOG_INFO, LOG_APP, 0, 0};

void PrimaryLogCallback(const LogType type, const LogLevel level,
    const unsigned int domain, const char *tag, const char *msg)
{
    g_record.primaryCount++;
    g_record.lastType = type;
    g_record.lastLevel = level;
    g_record.lastDomain = domain;
    g_record.lastTagLen = (tag != nullptr) ? strnlen(tag, MAX_CHECK_LEN) : 0;
    g_record.lastMsgLen = (msg != nullptr) ? strnlen(msg, MAX_CHECK_LEN) : 0;
}

void SecondaryLogCallback(const LogType type, const LogLevel level,
    const unsigned int domain, const char *tag, const char *msg)
{
    g_record.secondaryCount++;
    g_record.lastType = type;
    g_record.lastLevel = level;
    g_record.lastDomain = domain;
    g_record.lastTagLen = (tag != nullptr) ? strnlen(tag, MAX_CHECK_LEN) : 0;
    g_record.lastMsgLen = (msg != nullptr) ? strnlen(msg, MAX_CHECK_LEN) : 0;
}

void DispatchCallbackStep(uint8_t opByte, uint8_t argByte)
{
    LogLevel level = LEVELS[argByte % LEVEL_COUNT];
    uint8_t op = opByte % OP_COUNT;
    if (op == OP_SET_PRIMARY) {
        LOG_SetCallback(PrimaryLogCallback);
    } else if (op == OP_SET_SECONDARY) {
        LOG_SetCallback(SecondaryLogCallback);
    } else if (op == OP_CLEAR_CALLBACK) {
        LOG_SetCallback(nullptr);
    } else if (op == OP_SET_MIN_LEVEL) {
        HiLogSetAppMinLogLevel(level);
    } else if (op == OP_SET_PREFER_LEVEL) {
        PreferStrategy strategy = STRATEGIES[(opByte / OP_COUNT) % STRATEGY_COUNT];
        HiLogSetAppLogLevel(level, strategy);
    } else {
        LogType type = TYPES[(argByte / LEVEL_COUNT) % TYPE_COUNT];
        unsigned int domain = (type == LOG_APP) ?
            (APP_DOMAIN_BASE + (static_cast<unsigned int>(argByte) % APP_DOMAIN_SPAN)) : CORE_DOMAIN_BASE;
        (void)HiLogPrint(type, level, domain, "CB_PROBE", "cb");
    }
}

void HiLogCallbackStateFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < STEP_BYTES) {
        return;
    }
    g_record = {0, 0, 0, LOG_INFO, LOG_APP, 0, 0};
    LOG_SetCallback(PrimaryLogCallback);
    size_t steps = size / STEP_BYTES;
    if (steps > MAX_STEPS) {
        steps = MAX_STEPS;
    }
    for (size_t i = 0; i < steps; ++i) {
        DispatchCallbackStep(data[i * STEP_BYTES], data[i * STEP_BYTES + 1]);
    }
    LOG_SetCallback(nullptr);
    HiLogSetAppLogLevel(LOG_LEVEL_MIN, UNSET_LOGLEVEL);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogCallbackStateFuzzTest(data, size);
    return 0;
}
