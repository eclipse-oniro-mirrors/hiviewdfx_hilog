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

#include "logfilterdomain_fuzzer.h"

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
void DomainFilterFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    std::vector<HilogMsgParam> inserted = InsertFuzzMsgs(fdp, buffer);
    LogFilter filter = MakePassAllFilter();
    filter.blackDomain = fdp.ConsumeBool();
    filter.domainCount = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_DOMAINS);
    for (uint8_t i = 0; i < filter.domainCount; i++) {
        bool useInserted = !inserted.empty() && fdp.ConsumeBool();
        filter.domains[i] = useInserted ? inserted[i % inserted.size()].domain : ConsumeDomain(fdp);
    }
    QueryAll(buffer, filter);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::DomainFilterFuzz(fdp);
    return 0;
}
