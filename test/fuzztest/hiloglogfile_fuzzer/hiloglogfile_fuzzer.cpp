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

#include "hiloglogfile_fuzzer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../common/hilogd_fuzz_util.h"
#include "kmsg_parser.h"
#include "log_buffer.h"
#include "log_compress.h"
#include "log_domains.h"
#include "log_kmsg.h"
#include "log_stats.h"
#include "securec.h"

namespace OHOS {
using namespace FuzzUtil;

constexpr uint16_t VALID_LOG_LEVEL_MIN = static_cast<uint16_t>(LOG_DEBUG);
constexpr uint16_t VALID_LOG_LEVEL_MAX = static_cast<uint16_t>(LOG_LEVEL_MAX) - 1;
constexpr uint16_t VALID_LOG_TYPE_MIN = static_cast<uint16_t>(LOG_TYPE_MIN);
constexpr uint16_t VALID_LOG_TYPE_MAX = static_cast<uint16_t>(LOG_TYPE_MAX) - 1;

constexpr uint8_t LOGFILE_CHOICE_KMSG = 0;
constexpr uint8_t LOGFILE_CHOICE_PARSER = 1;
constexpr uint8_t LOGFILE_CHOICE_COMPRESS = 2;
constexpr uint8_t LOGFILE_CHOICE_DOMAINS = 3;
constexpr uint8_t LOGFILE_CHOICE_STATS = 4;
constexpr uint8_t LOGFILE_CHOICE_MIN = LOGFILE_CHOICE_KMSG;
constexpr uint8_t LOGFILE_CHOICE_MAX = LOGFILE_CHOICE_STATS;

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

    void TestKmsgParser(FuzzDataProvider& fdp)
    {
        std::vector<char> kmsgBuffer = fdp.ConsumeRemainingBytesAsVector<char>();
        if (kmsgBuffer.empty()) {
            std::string dummy = "<6>[    0.000000] Test kernel log message";
            kmsgBuffer.assign(dummy.begin(), dummy.end());
        }
        HiviewDFX::KmsgParser::ParseKmsg(kmsgBuffer);
    }

    void TestLogCompress(FuzzDataProvider& fdp)
    {
        constexpr size_t maxCompressTypeLen = 20;

        uint16_t typeVal = fdp.ConsumeIntegral<uint16_t>();
        HiviewDFX::LogCompress::CompressType2Str(typeVal);

        std::string typeStr = fdp.ConsumeRandomLengthString(maxCompressTypeLen);
        HiviewDFX::LogCompress::Str2CompressType(typeStr);

        HiviewDFX::LogPersisterBuffer inBuf;
        if (memset_s(inBuf.content, sizeof(inBuf.content), 0, sizeof(inBuf.content)) != EOK) {
            return;
        }

        size_t maxLen = MAX_PERSISTER_BUFFER_SIZE;
        std::string rawData = fdp.ConsumeBytesAsString(maxLen);
        if (rawData.length() > 0) {
            size_t copyLen = std::min((size_t)MAX_PERSISTER_BUFFER_SIZE, rawData.length());
            if (memcpy_s(inBuf.content, MAX_PERSISTER_BUFFER_SIZE, rawData.data(), copyLen) != EOK) {
                return;
            }
            inBuf.offset = static_cast<uint32_t>(copyLen);
        } else {
            inBuf.offset = 0;
        }

        HiviewDFX::LogPersisterBuffer outBuf;
        if (memset_s(&outBuf, sizeof(outBuf), 0, sizeof(outBuf)) != EOK) {
            return;
        }

        HiviewDFX::NoneCompress noneCompress;
        noneCompress.Compress(inBuf, outBuf);

        outBuf.offset = 0;
        HiviewDFX::ZlibCompress zlibCompress;
        zlibCompress.Compress(inBuf, outBuf);

        outBuf.offset = 0;
        HiviewDFX::ZstdCompress zstdCompress;
        zstdCompress.Compress(inBuf, outBuf);
    }

    void TestLogDomains(FuzzDataProvider& fdp)
    {
        uint16_t type = fdp.ConsumeIntegral<uint16_t>();
        uint32_t domain = fdp.ConsumeIntegral<uint32_t>();
        HiviewDFX::IsValidDomain((LogType)type, domain);
    }

    void TestLogStatsOneOp(HiviewDFX::LogStats& stats, FuzzDataProvider& fdp)
    {
        constexpr uint8_t maxStatsOpType = 3;
        constexpr size_t maxStatsTagLen = 16;
        constexpr uint8_t opStatsCount = 0;
        constexpr uint8_t opStatsReset = 1;
        constexpr uint8_t opStatsGet = 2;

        uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, maxStatsOpType);
        switch (op) {
            case opStatsCount: {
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
                info.tag = fdp.ConsumeRandomLengthString(maxStatsTagLen);
                stats.Count(info);
                break;
            }
            case opStatsReset: {
                if (fdp.ConsumeBool()) {
                    stats.Reset();
                }
                stats.Print();
                break;
            }
            case opStatsGet: {
                stats.GetDomainTable();
                stats.GetPidTable();
                stats.GetBeginTs();
                stats.GetBeginMono();

                uint32_t lines[LevelNum];
                stats.GetTotalLines(lines);

                uint64_t lens[LevelNum];
                stats.GetTotalLens(lens);

                stats.IsEnable();
                stats.IsTagEnable();

                {
                    auto lock = stats.GetLock();
                }
                break;
            }
            default:
                break;
        }
    }

    void TestLogStats(FuzzDataProvider& fdp)
    {
        constexpr int maxStatsOpCount = 20;

        HiviewDFX::LogStats stats;

        int opCount = fdp.ConsumeIntegralInRange<int>(0, maxStatsOpCount);
        for (int i = 0; i < opCount; ++i) {
            TestLogStatsOneOp(stats, fdp);
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    uint8_t choice = fdp.ConsumeIntegralInRange<uint8_t>(OHOS::LOGFILE_CHOICE_MIN, OHOS::LOGFILE_CHOICE_MAX);
    switch (choice) {
        case OHOS::LOGFILE_CHOICE_KMSG:
            OHOS::TestLogKmsg(fdp);
            break;
        case OHOS::LOGFILE_CHOICE_PARSER:
            OHOS::TestKmsgParser(fdp);
            break;
        case OHOS::LOGFILE_CHOICE_COMPRESS:
            OHOS::TestLogCompress(fdp);
            break;
        case OHOS::LOGFILE_CHOICE_DOMAINS:
            OHOS::TestLogDomains(fdp);
            break;
        default:
            OHOS::TestLogStats(fdp);
            break;
    }
    return 0;
}
