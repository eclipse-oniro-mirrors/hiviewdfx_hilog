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

#include "logstats_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"
#include "log_stats.h"

namespace OHOS {
namespace HiviewDFX {
StatsInfo ConsumeStatsInfo(FuzzedDataProvider &fdp)
{
    StatsInfo info;
    info.level = fdp.ConsumeIntegralInRange<uint16_t>(LOG_DEBUG, LOG_FATAL);
    info.type = fdp.ConsumeIntegralInRange<uint16_t>(LOG_APP, LOG_TYPE_MAX - 1);
    info.len = fdp.ConsumeIntegral<uint16_t>();
    info.dropped = fdp.ConsumeIntegral<uint16_t>();
    info.domain = ConsumeDomain(fdp);
    info.pid = fdp.ConsumeIntegral<uint32_t>();
    info.tv_sec = fdp.ConsumeIntegral<uint32_t>();
    info.tv_nsec = fdp.ConsumeIntegral<uint32_t>();
    info.mono_sec = fdp.ConsumeIntegral<uint32_t>();
    info.tag = fdp.ConsumeRandomLengthString(MAX_FUZZ_TAG_LEN);
    return info;
}

void LogStatsFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    LogStats &stats = buffer.GetStatsInfo();
    (void)stats.IsEnable();
    (void)stats.IsTagEnable();
    size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_FUZZ_MSG_COUNT);
    for (size_t i = 0; i < count && fdp.remaining_bytes() > 0; i++) {
        buffer.CountLog(ConsumeStatsInfo(fdp));
    }
    {
        auto lock = stats.GetLock();
        (void)stats.GetDomainTable();
        (void)stats.GetPidTable();
        (void)stats.GetBeginTs();
        (void)stats.GetBeginMono();
        uint32_t totalLines[LevelNum] = {0};
        uint64_t totalLens[LevelNum] = {0};
        stats.GetTotalLines(totalLines);
        stats.GetTotalLens(totalLens);
    }
    buffer.ResetStats();
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::LogStatsFuzz(fdp);
    return 0;
}
