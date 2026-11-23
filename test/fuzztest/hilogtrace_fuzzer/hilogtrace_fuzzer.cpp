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

#include "hilogtrace_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "hilog/log.h"

namespace OHOS {
namespace {
constexpr size_t SPAN_ID_COUNT = 2;
constexpr size_t MIN_DATA_SIZE = SPAN_ID_COUNT * sizeof(uint64_t) + sizeof(uint32_t);
constexpr size_t OFFSET_CHAIN_ID = 0;
constexpr size_t OFFSET_SPAN_ID = sizeof(uint64_t);
constexpr size_t OFFSET_FLAGS = SPAN_ID_COUNT * sizeof(uint64_t);
constexpr uint32_t MAX_FLAGS = 0xFF;
constexpr unsigned int TRACE_DOMAIN = 0xD002D00;
constexpr LogLevel LEVELS[] = { LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL };
constexpr size_t LEVEL_COUNT = sizeof(LEVELS) / sizeof(LEVELS[0]);

void TraceLogPrintFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_DATA_SIZE) {
        return;
    }
    uint64_t chainId = *reinterpret_cast<const uint64_t *>(data + OFFSET_CHAIN_ID);
    uint64_t spanId = *reinterpret_cast<const uint64_t *>(data + OFFSET_SPAN_ID);
    uint32_t flags = (*reinterpret_cast<const uint32_t *>(data + OFFSET_FLAGS)) & MAX_FLAGS;
    LogLevel level = LEVELS[flags % LEVEL_COUNT];
    (void)HiLogIsLoggable(TRACE_DOMAIN, "HILOG_TRACE_FUZZ", level);
    (void)HiLogPrint(LOG_CORE, level, TRACE_DOMAIN, "HILOG_TRACE_FUZZ",
        "chainId=%{public}llu spanId=%{public}llu flags=%{public}u",
        static_cast<unsigned long long>(chainId),
        static_cast<unsigned long long>(spanId), flags);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::TraceLogPrintFuzzTest(data, size);
    return 0;
}