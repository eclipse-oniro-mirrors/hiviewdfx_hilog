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

#include "hilogbufferinsert_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_FILL_COUNT = 200;
constexpr size_t FILL_CONTENT_LEN = 512;

void InsertFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(fdp.ConsumeBool());
    InsertFuzzMsgs(fdp, buffer);
}

void InsertUntilFullFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(fdp.ConsumeBool());
    HilogMsgParam param = ConsumeHilogMsgParam(fdp);
    param.type = param.type % LOG_TYPE_MAX;
    param.content.resize(FILL_CONTENT_LEN, 'A');
    buffer.SetBuffLen(param.type, MIN_BUFFER_SIZE);

    std::vector<char> msg = BuildHilogMsg(param);
    bool isFull = false;
    buffer.Insert(AsHilogMsg(msg), isFull);
    HilogBuffer::ReaderId readerId = buffer.CreateBufReader([]() {});
    (void)buffer.Query(MakePassAllFilter(), readerId);
    for (size_t i = 0; i < MAX_FILL_COUNT && !isFull; i++) {
        buffer.Insert(AsHilogMsg(msg), isFull);
    }
    buffer.RemoveBufReader(readerId);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::InsertFuzz(fdp);
    OHOS::HiviewDFX::InsertUntilFullFuzz(fdp);
    return 0;
}
