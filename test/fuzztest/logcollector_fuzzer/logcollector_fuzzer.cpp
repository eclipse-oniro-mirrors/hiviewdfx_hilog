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

#include "logcollector_fuzzer.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"
#include "log_collector.h"

namespace OHOS {
namespace HiviewDFX {
void OnDataRecvFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    LogCollector collector(buffer);
    collector.SetLogFlowControl(fdp.ConsumeBool());
    collector.SetDebuggable(fdp.ConsumeBool());
    size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_FUZZ_MSG_COUNT);
    for (size_t i = 0; i < count && fdp.remaining_bytes() > 0; i++) {
        std::vector<char> data = BuildHilogMsg(ConsumeHilogMsgParam(fdp));
        int dataLen = static_cast<int>(data.size());
#ifdef __RECV_MSG_WITH_UCRED_
        struct ucred cred = {};
        cred.pid = fdp.ConsumeIntegral<pid_t>();
        cred.uid = fdp.ConsumeIntegral<uid_t>();
        collector.onDataRecv(cred, data, dataLen);
#else
        collector.onDataRecv(data, dataLen);
#endif
    }
}

void InsertDropInfoFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    LogCollector collector(buffer);
    std::vector<char> data = BuildHilogMsg(ConsumeHilogMsgParam(fdp));
    collector.InsertDropInfo(AsHilogMsg(data), fdp.ConsumeIntegral<int>());
    (void)collector.InsertLogToBuffer(AsHilogMsg(data));
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::OnDataRecvFuzz(fdp);
    OHOS::HiviewDFX::InsertDropInfoFuzz(fdp);
    return 0;
}
