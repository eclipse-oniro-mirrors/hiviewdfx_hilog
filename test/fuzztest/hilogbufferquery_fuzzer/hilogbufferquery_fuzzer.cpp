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

#include "hilogbufferquery_fuzzer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "log_buffer.h"
#include "log_filter.h"
#include "securec.h"

#include "../common/hilogd_fuzz_util.h"

namespace OHOS {
using namespace FuzzUtil;

    // Seed one valid log so Query always has data and a live reader.
    void SeedQueryLog(HiviewDFX::HilogBuffer& hilogBuffer)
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
        SeedQueryLog(hilogBuffer);
        HiviewDFX::HilogBuffer::ReaderId id = hilogBuffer.CreateBufReader([]() {});
        hilogBuffer.Query(filter, id, tailCount);
        hilogBuffer.RemoveBufReader(id);
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    bool isSupportSkipLog = fdp.ConsumeBool();
    OHOS::HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
    hilogBuffer.InitBuffHead();
    hilogBuffer.InitBuffLen();
    OHOS::TestHilogBufferQuery(hilogBuffer, fdp);
    return 0;
}
