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

#include "hilogtrace_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "hilog/log.h"
#include "hilog_trace.h"
#include "securec.h"

namespace OHOS {
namespace {
struct TraceFuzzInput {
    uint64_t chainId;
    uint64_t spanId;
    uint64_t parentSpanId;
    uint32_t flag;
    int32_t rawRet;
    uint8_t retMode;
    uint8_t actionMask;
};

constexpr unsigned int TRACE_FUZZ_DOMAIN = 0xD002D00;
constexpr const char *TRACE_FUZZ_TAG = "HILOG_TRACE_FUZZ";
constexpr uint8_t RET_MODE_COUNT = 3;
constexpr uint8_t RET_MODE_WITH_SPAN = 0;
constexpr uint8_t RET_MODE_INVALID = 1;
constexpr uint8_t ACTION_REGISTER_DUP = 0x01;
constexpr uint8_t ACTION_UNREGISTER_MISMATCH = 0x02;
constexpr uint8_t ACTION_REGISTER_NULL = 0x04;

TraceFuzzInput g_traceInput = {0, 0, 0, 0, 0, 0, 0};

int FuzzGetTraceIdCallback(uint64_t *chainId, uint32_t *flag, uint64_t *spanId, uint64_t *parentSpanId)
{
    if (chainId != nullptr) {
        *chainId = g_traceInput.chainId;
    }
    if (flag != nullptr) {
        *flag = g_traceInput.flag;
    }
    if (spanId != nullptr) {
        *spanId = g_traceInput.spanId;
    }
    if (parentSpanId != nullptr) {
        *parentSpanId = g_traceInput.parentSpanId;
    }
    uint8_t mode = g_traceInput.retMode % RET_MODE_COUNT;
    if (mode == RET_MODE_WITH_SPAN) {
        return 0;
    }
    if (mode == RET_MODE_INVALID) {
        return -1;
    }
    return (g_traceInput.rawRet == -1) ? 1 : static_cast<int>(g_traceInput.rawRet);
}

int AltGetTraceIdCallback(uint64_t *chainId, uint32_t *flag, uint64_t *spanId, uint64_t *parentSpanId)
{
    (void)chainId;
    (void)flag;
    (void)spanId;
    (void)parentSpanId;
    return -1;
}

void HiLogTraceRegisterFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
    g_traceInput = {0, 0, 0, 0, 0, 0, 0};
    size_t copyLen = (size < sizeof(TraceFuzzInput)) ? size : sizeof(TraceFuzzInput);
    if (memcpy_s(&g_traceInput, sizeof(TraceFuzzInput), data, copyLen) != EOK) {
        return;
    }

    HiLogUnregisterGetIdFun(FuzzGetTraceIdCallback);
    HiLogUnregisterGetIdFun(AltGetTraceIdCallback);

    if ((g_traceInput.actionMask & ACTION_REGISTER_NULL) != 0) {
        (void)HiLogRegisterGetIdFun(nullptr);
        HiLogUnregisterGetIdFun(nullptr);
    }

    if (HiLogRegisterGetIdFun(FuzzGetTraceIdCallback) == 0) {
        if ((g_traceInput.actionMask & ACTION_REGISTER_DUP) != 0) {
            (void)HiLogRegisterGetIdFun(AltGetTraceIdCallback);
        }
        if ((g_traceInput.actionMask & ACTION_UNREGISTER_MISMATCH) != 0) {
            HiLogUnregisterGetIdFun(AltGetTraceIdCallback);
        }
        (void)HiLogPrint(LOG_CORE, LOG_INFO, TRACE_FUZZ_DOMAIN, TRACE_FUZZ_TAG, "trace");
        HiLogUnregisterGetIdFun(FuzzGetTraceIdCallback);
    }
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::HiLogTraceRegisterFuzzTest(data, size);
    return 0;
}
