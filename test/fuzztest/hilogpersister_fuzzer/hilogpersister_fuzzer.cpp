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

#include "hilogpersister_fuzzer.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "log_buffer.h"
#include "log_persister.h"
#include "securec.h"

namespace OHOS {

    void InsertPersisterLog(FuzzedDataProvider& fdp, HiviewDFX::HilogBuffer& hilogBuffer)
    {
        constexpr size_t persisterTagLen = 10;
        constexpr size_t msgExtraBuffer = 20;
        constexpr uint16_t defaultMsgLevel = 1;
        constexpr uint16_t defaultMsgType = 1;

        size_t totalLen = sizeof(HilogMsg) + persisterTagLen + msgExtraBuffer;
        std::vector<uint8_t> buf(totalLen);
        HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
        msg->len = totalLen;
        msg->tagLen = persisterTagLen;
        msg->level = defaultMsgLevel;
        msg->type = defaultMsgType;
        std::string payload = fdp.ConsumeRandomLengthString(persisterTagLen + msgExtraBuffer);
        if (!payload.empty()) {
            if (memcpy_s(buf.data() + sizeof(HilogMsg), buf.size() - sizeof(HilogMsg),
                payload.data(), payload.size()) != EOK) {
                return;
            }
        }
        buf[sizeof(HilogMsg) + persisterTagLen - 1] = 0;
        buf[totalLen - 1] = 0;
        bool isFull = false;
        hilogBuffer.Insert(*msg, isFull);
    }

    void TestLogPersister(FuzzedDataProvider& fdp)
    {
        constexpr uint32_t minFileSize = 1024;
        constexpr uint32_t maxFileSize = 1024 * 1024;
        constexpr uint32_t minFileNum = 1;
        constexpr uint32_t maxFileNum = 10;
        constexpr int persisterHibernateMs = 10;

        HiviewDFX::LogPersister::Clear();
        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);

        std::shared_ptr<HiviewDFX::LogPersister> persister = HiviewDFX::LogPersister::CreateLogPersister(hilogBuffer);
        if (persister) {
            HiviewDFX::PersistRecoveryInfo info;
            if (memset_s(&info, sizeof(info), 0, sizeof(info)) != EOK) {
                return;
            }
            info.index = 0;
            info.msg.compressAlg = 0;
            std::string p = "fuzz_log";
            if (strncpy_s(info.msg.filePath, FILE_PATH_MAX_LEN, p.c_str(), FILE_PATH_MAX_LEN - 1) != EOK) {
                return;
            }
            info.msg.fileSize = fdp.ConsumeIntegralInRange<uint32_t>(minFileSize, maxFileSize);
            info.msg.fileNum = fdp.ConsumeIntegralInRange<uint32_t>(minFileNum, maxFileNum);
            info.msg.jobId = fdp.ConsumeIntegral<uint32_t>();

            persister->Init(info, false);
            persister->Start();

            InsertPersisterLog(fdp, hilogBuffer);

            std::this_thread::sleep_for(std::chrono::milliseconds(persisterHibernateMs));
            HiviewDFX::LogPersistQueryResult result;
            persister->FillInfo(result);
            persister->Stop();
            persister->Deinit();
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzedDataProvider fdp(data, size);
    OHOS::TestLogPersister(fdp);
    return 0;
}
