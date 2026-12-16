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

#include "hiloglogkmsg_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include "kmsg_parser.h"
#include "log_buffer.h"
#include "log_kmsg.h"

#include "../common/hilogd_fuzz_util.h"

namespace OHOS {
using namespace FuzzUtil;

    void TestLogKmsg(FuzzDataProvider& fdp)
    {
        constexpr int maxKmsgOpCount = 10;
        constexpr uint8_t maxKmsgOpType = 2;
        constexpr uint8_t opStartStop = 0;
        constexpr uint8_t opReadKmsg = 1;

        static HiviewDFX::HilogBuffer* sharedBuffer = nullptr;
        if (!sharedBuffer) {
            sharedBuffer = new HiviewDFX::HilogBuffer(false);
            sharedBuffer->InitBuffHead();
            sharedBuffer->InitBuffLen();
        }

        HiviewDFX::LogKmsg& logKmsg = HiviewDFX::LogKmsg::GetInstance(*sharedBuffer);

        int opCount = fdp.ConsumeIntegralInRange<int>(0, maxKmsgOpCount);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, maxKmsgOpType);
            switch (op) {
                case opStartStop: {
                    logKmsg.Start();
                    logKmsg.Stop();
                    break;
                }
                case opReadKmsg: {
                    HiviewDFX::KmsgParser parser;
                    logKmsg.LinuxReadOneKmsg(parser);
                    break;
                }
                default:
                    break;
            }
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    OHOS::TestLogKmsg(fdp);
    return 0;
}
