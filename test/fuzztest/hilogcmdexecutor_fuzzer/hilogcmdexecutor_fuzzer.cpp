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

#include "hilogcmdexecutor_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cmd_executor.h"
#include "log_buffer.h"
#include "log_collector.h"

#include "../common/hilogd_fuzz_util.h"

namespace OHOS {
using namespace FuzzUtil;

    void TestCmdExecutor(FuzzDataProvider& fdp)
    {
        constexpr int maxCmdCount = 10;
        constexpr size_t maxSockNameLen = 20;

        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
        HiviewDFX::HilogBuffer kmsgBuffer(isSupportSkipLog); // Use hilog buffer for test for kmsg
        HiviewDFX::LogCollector logCollector(hilogBuffer);
        HiviewDFX::CmdList cmdList;

        int cmdCount = fdp.ConsumeIntegralInRange<int>(0, maxCmdCount);
        for (int i = 0; i < cmdCount; ++i) {
            cmdList.push_back((IoctlCmd)fdp.ConsumeIntegral<uint8_t>());
        }

        std::string sockName = fdp.ConsumeRandomLengthString(maxSockNameLen);
        if (sockName.empty()) {
            sockName = "fuzz_sock";
        }
        HiviewDFX::CmdExecutor executor(logCollector, hilogBuffer, kmsgBuffer, cmdList, sockName);
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    OHOS::TestCmdExecutor(fdp);
    return 0;
}
