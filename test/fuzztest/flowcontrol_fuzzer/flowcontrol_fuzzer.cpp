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

#include "flowcontrol_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "flow_control.h"
#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_CTRL_COUNT = 20;
constexpr uint32_t MAX_MONO_STEP = 3;

void FlowCtrlDomainFuzz(FuzzedDataProvider &fdp)
{
    std::vector<char> data = BuildHilogMsg(ConsumeHilogMsgParam(fdp));
    HilogMsg &msg = *reinterpret_cast<HilogMsg *>(data.data());
    size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_CTRL_COUNT);
    for (size_t i = 0; i < count; i++) {
        (void)FlowCtrlDomain(msg);
        msg.mono_sec += fdp.ConsumeIntegralInRange<uint32_t>(0, MAX_MONO_STEP);
    }
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::FlowCtrlDomainFuzz(fdp);
    return 0;
}
