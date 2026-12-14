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

#include "logfiltertag_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
void CopyTag(char (&dest)[MAX_TAG_LEN], const std::string &src)
{
    size_t len = std::min(src.size(), static_cast<size_t>(MAX_TAG_LEN - 1));
    std::copy(src.begin(), src.begin() + len, dest);
    dest[len] = '\0';
}

void TagFilterFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    std::vector<HilogMsgParam> inserted = InsertFuzzMsgs(fdp, buffer);
    LogFilter filter = MakePassAllFilter();
    filter.blackTag = fdp.ConsumeBool();
    filter.tagCount = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_TAGS);
    for (uint8_t i = 0; i < filter.tagCount; i++) {
        bool useInserted = !inserted.empty() && fdp.ConsumeBool();
        CopyTag(filter.tags[i], useInserted ? inserted[i % inserted.size()].tag :
            fdp.ConsumeRandomLengthString(MAX_TAG_LEN));
    }
    QueryAll(buffer, filter);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::TagFilterFuzz(fdp);
    return 0;
}
