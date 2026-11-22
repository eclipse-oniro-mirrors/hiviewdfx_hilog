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
constexpr uint8_t TRACE_CHOICE_COUNT = 4;
constexpr uint8_t CHOICE_REGISTER_NULL = 0;
constexpr uint8_t CHOICE_REGISTER_FUNC = 1;
constexpr uint8_t CHOICE_REGISTER_AND_UNREGISTER = 2;

int TestRegisterFunc(uint64_t *chainId, uint32_t *flag,
    uint64_t *spanId, uint64_t *parentSpanId)
{
    if (chainId != nullptr) {
        *chainId = 0;
    }
    if (flag != nullptr) {
        *flag = 0;
    }
    if (spanId != nullptr) {
        *spanId = 0;
    }
    if (parentSpanId != nullptr) {
        *parentSpanId = 0;
    }
    return 0;
}

void RegisterTraceFuzzTest(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return;
    }
    uint8_t choice = data[0] % TRACE_CHOICE_COUNT;
    if (choice == CHOICE_REGISTER_NULL) {
        HiLogRegisterGetIdFun(nullptr);
    } else if (choice == CHOICE_REGISTER_FUNC) {
        HiLogRegisterGetIdFun(TestRegisterFunc);
    } else if (choice == CHOICE_REGISTER_AND_UNREGISTER) {
        HiLogRegisterGetIdFun(TestRegisterFunc);
        HiLogUnregisterGetIdFun(TestRegisterFunc);
    } else {
        HiLogUnregisterGetIdFun(nullptr);
    }
}
} // namespace
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::RegisterTraceFuzzTest(data, size);
    return 0;
}