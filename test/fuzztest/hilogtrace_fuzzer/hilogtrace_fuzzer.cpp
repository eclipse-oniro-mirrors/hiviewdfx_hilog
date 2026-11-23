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

#include "hilog_trace.h"

namespace OHOS {
namespace {
constexpr size_t SPAN_ID_COUNT = 2;
constexpr size_t MIN_DATA_SIZE = SPAN_ID_COUNT * sizeof(uint64_t) + sizeof(uint32_t);
constexpr size_t OFFSET_CHAIN_ID = 0;
constexpr size_t OFFSET_SPAN_ID = sizeof(uint64_t);
constexpr size_t OFFSET_PARENT_SPAN_ID = SPAN_ID_COUNT * sizeof(uint64_t);
constexpr uint32_t MAX_FLAGS = 0xFF;
constexpr uint8_t TOGGLE_MODULO = 2;
constexpr uint64_t TEST_CHAIN_ID = 0x123456789ABCDEF0ULL;
constexpr uint64_t TEST_SPAN_ID = 0x11112222ULL;
constexpr uint64_t TEST_PARENT_SPAN_ID = 0x33334444ULL;

uint64_t TestIdHandler(uint64_t *chainId, uint32_t *flags, uint64_t *spanId, uint64_t *parentSpanId)
{
    if (chainId != nullptr) {
        *chainId = TEST_CHAIN_ID;
    }
    if (flags != nullptr) {
        *flags = 1;
    }
    if (spanId != nullptr) {
        *spanId = TEST_SPAN_ID;
    }
    if (parentSpanId != nullptr) {
        *parentSpanId = TEST_PARENT_SPAN_ID;
    }
    return 0;
}

void RegisterIdHandlerFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
    if (data[0] % TOGGLE_MODULO == 0) {
        RegisterTraceIdHandler(TestIdHandler);
    } else {
        UnregisterTraceIdHandler(TestIdHandler);
    }
}

void ParseTraceIdFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < MIN_DATA_SIZE) {
        return;
    }
    uint64_t chainId = *reinterpret_cast<const uint64_t *>(data + OFFSET_CHAIN_ID);
    uint64_t spanId = *reinterpret_cast<const uint64_t *>(data + OFFSET_SPAN_ID);
    uint32_t flags = (*reinterpret_cast<const uint32_t *>(data + OFFSET_PARENT_SPAN_ID)) & MAX_FLAGS;
    (void)chainId;
    (void)spanId;
    (void)flags;
    RegisterTraceIdHandler(TestIdHandler);
    UnregisterTraceIdHandler(TestIdHandler);
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::RegisterIdHandlerFuzzTest(data, size);
    OHOS::ParseTraceIdFuzzTest(data, size);
    return 0;
}