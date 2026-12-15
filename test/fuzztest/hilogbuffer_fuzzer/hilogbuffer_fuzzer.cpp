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

#include "hilogbuffer_fuzzer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../common/hilogd_fuzz_util.h"
#include "log_buffer.h"
#include "log_filter.h"
#include "log_stats.h"
#include "securec.h"

namespace OHOS {
using namespace FuzzUtil;

constexpr uint16_t VALID_LOG_LEVEL_MIN = static_cast<uint16_t>(LOG_DEBUG);
constexpr uint16_t VALID_LOG_LEVEL_MAX = static_cast<uint16_t>(LOG_LEVEL_MAX) - 1;
constexpr uint16_t VALID_LOG_TYPE_MIN = static_cast<uint16_t>(LOG_TYPE_MIN);
constexpr uint16_t VALID_LOG_TYPE_MAX = static_cast<uint16_t>(LOG_TYPE_MAX) - 1;

    void TestHilogBufferInsert(HiviewDFX::HilogBuffer& hilogBuffer, FuzzDataProvider& fdp)
    {
        constexpr uint16_t maxContentLen = 100;
        constexpr char fillChar = 'A';
        uint16_t tagLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
        uint16_t contentLen = fdp.ConsumeIntegralInRange<uint16_t>(1, maxContentLen);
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

        bool isFull = false;
        hilogBuffer.Insert(*msg, isFull);
    }

    void InsertFixedLog(HiviewDFX::HilogBuffer& hilogBuffer)
    {
        constexpr char tag[] = "fuzz";
        constexpr char content[] = "log";
        constexpr size_t totalLen = sizeof(HilogMsg) + sizeof(tag) + sizeof(content);
        std::vector<uint8_t> buf(totalLen, 0);
        HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
        msg->len = static_cast<uint16_t>(totalLen);
        msg->version = 0;
        msg->type = LOG_APP;
        msg->level = LOG_INFO;
        msg->tagLen = sizeof(tag);
        if (memcpy_s(msg->tag, sizeof(tag), tag, sizeof(tag)) != EOK) {
            return;
        }
        if (memcpy_s(msg->tag + sizeof(tag), sizeof(content), content, sizeof(content)) != EOK) {
            return;
        }
        bool isFull = false;
        hilogBuffer.Insert(*msg, isFull);
    }

    void TestHilogBufferQuery(HiviewDFX::HilogBuffer& hilogBuffer, FuzzDataProvider& fdp)
    {
        constexpr int maxQueryTail = 100;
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

        int tailCount = fdp.ConsumeIntegralInRange<int>(0, maxQueryTail);
        // Query needs a registered reader. Insert a valid log first so querying with a
        // non-zero tail count never dereferences the end iterator of an empty buffer.
        InsertFixedLog(hilogBuffer);
        HiviewDFX::HilogBuffer::ReaderId id = hilogBuffer.CreateBufReader([]() {});
        hilogBuffer.Query(filter, id, tailCount);
        hilogBuffer.RemoveBufReader(id);
    }

    void TestHilogBufferCountLog(HiviewDFX::HilogBuffer& hilogBuffer, FuzzDataProvider& fdp)
    {
        constexpr size_t countLogTagLen = 16;
        HiviewDFX::StatsInfo info;
        info.level = fdp.ConsumeIntegralInRange<uint16_t>(VALID_LOG_LEVEL_MIN, VALID_LOG_LEVEL_MAX);
        info.type = fdp.ConsumeIntegralInRange<uint16_t>(VALID_LOG_TYPE_MIN, VALID_LOG_TYPE_MAX);
        info.len = fdp.ConsumeIntegral<uint16_t>();
        info.dropped = fdp.ConsumeIntegral<uint16_t>();
        info.domain = fdp.ConsumeIntegral<uint32_t>();
        info.pid = fdp.ConsumeIntegral<uint32_t>();
        info.tv_sec = fdp.ConsumeIntegral<uint32_t>();
        info.tv_nsec = fdp.ConsumeIntegral<uint32_t>();
        info.mono_sec = fdp.ConsumeIntegral<uint32_t>();
        info.tag = fdp.ConsumeRandomLengthString(countLogTagLen);
        hilogBuffer.CountLog(info);
    }

    void TestHilogBufferOneOp(HiviewDFX::HilogBuffer& hilogBuffer, FuzzDataProvider& fdp)
    {
        constexpr uint8_t maxBufferOpType = 5;
        constexpr uint8_t opInsert = 0;
        constexpr uint8_t opQuery = 1;
        constexpr uint8_t opDelete = 2;
        constexpr uint8_t opBuffLen = 3;
        constexpr uint8_t opCountLog = 4;
        constexpr uint8_t opStats = 5;

        uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, maxBufferOpType);
        switch (op) {
            case opInsert:
                TestHilogBufferInsert(hilogBuffer, fdp);
                break;
            case opQuery:
                TestHilogBufferQuery(hilogBuffer, fdp);
                break;
            case opDelete:
                hilogBuffer.Delete(fdp.ConsumeIntegral<uint16_t>());
                break;
            case opBuffLen: {
                uint16_t type = fdp.ConsumeIntegral<uint16_t>();
                hilogBuffer.GetBuffLen(type);
                hilogBuffer.SetBuffLen(type, fdp.ConsumeIntegral<uint64_t>());
                break;
            }
            case opCountLog:
                TestHilogBufferCountLog(hilogBuffer, fdp);
                break;
            case opStats:
                hilogBuffer.GetStatsInfo();
                if (fdp.ConsumeBool()) {
                    hilogBuffer.ResetStats();
                }
                break;
            default:
                break;
        }
    }

    void TestHilogBuffer(FuzzDataProvider& fdp)
    {
        constexpr int maxBufferOpCount = 50;
        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);

        hilogBuffer.InitBuffHead();
        hilogBuffer.InitBuffLen();

        int opCount = fdp.ConsumeIntegralInRange<int>(0, maxBufferOpCount);
        for (int i = 0; i < opCount; ++i) {
            TestHilogBufferOneOp(hilogBuffer, fdp);
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    OHOS::TestHilogBuffer(fdp);
    return 0;
}
