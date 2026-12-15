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

#include "hilogcollector_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "cmd_executor.h"
#include "flow_control.h"
#include "../common/hilogd_fuzz_util.h"
#include "log_buffer.h"
#include "log_collector.h"
#include "log_filter.h"
#include "securec.h"

namespace OHOS {
using namespace FuzzUtil;

constexpr uint8_t COLLECTOR_CHOICE_CMD_EXECUTOR = 0;
constexpr uint8_t COLLECTOR_CHOICE_LOG_COLLECTOR = 1;
constexpr uint8_t COLLECTOR_CHOICE_LOG_FILTER = 2;
constexpr uint8_t COLLECTOR_CHOICE_MIN = COLLECTOR_CHOICE_CMD_EXECUTOR;
constexpr uint8_t COLLECTOR_CHOICE_MAX = COLLECTOR_CHOICE_LOG_FILTER;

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

    void TestLogCollectorOneOp(HiviewDFX::LogCollector& logCollector, FuzzDataProvider& fdp)
    {
        constexpr uint8_t maxCollectorOpType = 2;
        constexpr uint16_t maxCollectorContentLen = 100;
        constexpr uint8_t opInsertLog = 0;
        constexpr uint8_t opFlowControl = 1;
        constexpr uint8_t opDebuggable = 2;
        constexpr char fillChar = 'A';

        uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, maxCollectorOpType);
        switch (op) {
            case opInsertLog: {
                uint16_t tagLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
                uint16_t contentLen = fdp.ConsumeIntegralInRange<uint16_t>(1, maxCollectorContentLen);
                size_t totalLen = sizeof(HilogMsg) + tagLen + contentLen;
                std::vector<uint8_t> buf(totalLen);
                HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                msg->len = totalLen;
                msg->version = 0;
                msg->type = fdp.ConsumeIntegral<uint16_t>();
                msg->level = fdp.ConsumeIntegral<uint16_t>();
                msg->tagLen = tagLen;
                msg->tv_sec = fdp.ConsumeIntegral<uint32_t>();
                msg->tv_nsec = fdp.ConsumeIntegral<uint32_t>();
                msg->mono_sec = fdp.ConsumeIntegral<uint32_t>();
                msg->pid = fdp.ConsumeIntegral<uint32_t>();
                msg->tid = fdp.ConsumeIntegral<uint32_t>();
                msg->domain = fdp.ConsumeIntegral<uint32_t>();

                std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), fillChar);
                buf[sizeof(HilogMsg) + tagLen - 1] = '\0';
                buf[totalLen - 1] = '\0';

                logCollector.InsertLogToBuffer(*msg);
                break;
            }
            case opFlowControl: {
                logCollector.SetLogFlowControl(fdp.ConsumeBool());
                break;
            }
            case opDebuggable: {
                logCollector.SetDebuggable(fdp.ConsumeBool());
                break;
            }
            default:
                break;
        }
    }

    void TestLogCollector(FuzzDataProvider& fdp)
    {
        constexpr int maxCollectorOpCount = 20;

        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
        HiviewDFX::LogCollector logCollector(hilogBuffer);

        int opCount = fdp.ConsumeIntegralInRange<int>(0, maxCollectorOpCount);
        for (int i = 0; i < opCount; ++i) {
            TestLogCollectorOneOp(logCollector, fdp);
        }
    }

    void TestLogFilter(FuzzDataProvider& fdp)
    {
        HiviewDFX::LogFilter filter;
        if (memset_s(&filter, sizeof(HiviewDFX::LogFilter), 0, sizeof(HiviewDFX::LogFilter)) != EOK) {
            return;
        }
        filter.types = fdp.ConsumeIntegral<uint16_t>();
        filter.levels = fdp.ConsumeIntegral<uint16_t>();
        filter.blackDomain = fdp.ConsumeBool();
        filter.domainCount = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_DOMAINS);
        for (int k = 0; k < filter.domainCount; ++k) {
            filter.domains[k] = fdp.ConsumeIntegral<uint32_t>();
        }

        filter.blackTag = fdp.ConsumeBool();
        filter.tagCount = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_TAGS);
        for (int k = 0; k < filter.tagCount; ++k) {
            std::string t = fdp.ConsumeRandomLengthString(MAX_TAG_LEN - 1);
            if (strncpy_s(filter.tags[k], MAX_TAG_LEN, t.c_str(), MAX_TAG_LEN - 1) != EOK) {
                continue;
            }
        }

        filter.blackPid = fdp.ConsumeBool();
        filter.pidCount = fdp.ConsumeIntegralInRange<int>(0, MAX_PIDS);
        for (int k = 0; k < filter.pidCount; ++k) {
            filter.pids[k] = fdp.ConsumeIntegral<uint32_t>();
        }

        std::string regex = fdp.ConsumeRandomLengthString(MAX_REGEX_STR_LEN - 1);
        if (strncpy_s(filter.regex, MAX_REGEX_STR_LEN, regex.c_str(), MAX_REGEX_STR_LEN - 1) != EOK) {
            return;
        }

        filter.Print();
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    uint8_t choice = fdp.ConsumeIntegralInRange<uint8_t>(OHOS::COLLECTOR_CHOICE_MIN, OHOS::COLLECTOR_CHOICE_MAX);
    if (choice == OHOS::COLLECTOR_CHOICE_CMD_EXECUTOR) {
        OHOS::TestCmdExecutor(fdp);
    } else if (choice == OHOS::COLLECTOR_CHOICE_LOG_COLLECTOR) {
        OHOS::TestLogCollector(fdp);
    } else {
        OHOS::TestLogFilter(fdp);
    }
    return 0;
}
