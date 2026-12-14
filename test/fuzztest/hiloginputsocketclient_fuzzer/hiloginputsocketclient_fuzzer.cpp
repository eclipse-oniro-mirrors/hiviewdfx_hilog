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

#include "hiloginputsocketclient_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog/log.h"
#include "hilog_input_socket_client.h"
#include "socket_fuzzer_util.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_FUZZ_TAG_LEN = 48;
constexpr size_t MAX_FUZZ_CONTENT_LEN = 1024;

void HilogWriteLogMessageFuzz(FuzzedDataProvider &fdp)
{
    HilogMsg header = {};
    header.type = fdp.ConsumeIntegralInRange<uint16_t>(LOG_APP, LOG_TYPE_MAX);
    header.level = fdp.ConsumeIntegralInRange<uint16_t>(LOG_DEBUG, LOG_FATAL);
    header.domain = fdp.ConsumeIntegral<uint32_t>();
    header.tv_sec = fdp.ConsumeIntegral<uint32_t>();
    header.tv_nsec = fdp.ConsumeIntegral<uint32_t>();
    header.pid = fdp.ConsumeIntegral<uint32_t>();
    header.tid = fdp.ConsumeIntegral<uint32_t>();
    std::string tag = fdp.ConsumeRandomLengthString(MAX_FUZZ_TAG_LEN);
    std::string content = fdp.ConsumeRandomLengthString(MAX_FUZZ_CONTENT_LEN);
    (void)HilogWriteLogMessage(&header, tag.c_str(), static_cast<uint16_t>(tag.size() + 1),
        content.c_str(), static_cast<uint16_t>(content.size() + 1));
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::HilogWriteLogMessageFuzz(fdp);
    return 0;
}
