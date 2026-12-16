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

#include "hilogcompress_fuzzer.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "log_compress.h"
#include "securec.h"

#include "../common/hilogd_fuzz_util.h"

namespace OHOS {
using namespace FuzzUtil;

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

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    OHOS::TestLogCompress(fdp);
    return 0;
}
