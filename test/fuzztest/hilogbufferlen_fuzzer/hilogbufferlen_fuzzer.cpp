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

#include "hilogbufferlen_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
void BuffLenFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    uint16_t type = fdp.ConsumeIntegralInRange<uint16_t>(LOG_APP, LOG_TYPE_MAX);
    uint64_t size = fdp.ConsumeIntegralInRange<uint64_t>(0, MAX_BUFFER_SIZE + MIN_BUFFER_SIZE);
    (void)buffer.GetBuffLen(type);
    (void)buffer.SetBuffLen(type, size);
    (void)buffer.GetBuffLen(type);
}

void DeleteFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    InsertFuzzMsgs(fdp, buffer);
    (void)buffer.Delete(fdp.ConsumeIntegralInRange<uint16_t>(LOG_APP, LOG_TYPE_MAX));
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::BuffLenFuzz(fdp);
    OHOS::HiviewDFX::DeleteFuzz(fdp);
    return 0;
}
