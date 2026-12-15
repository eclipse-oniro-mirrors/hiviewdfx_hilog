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

#include "../common/hilogd_fuzz_util.h"
#include "log_buffer.h"
#include "log_filter.h"
#include "log_persister.h"
#include "log_persister_rotator.h"
#include "securec.h"

namespace OHOS {
using namespace FuzzUtil;

    void TestLogPersister(FuzzDataProvider& fdp)
    {
        constexpr uint32_t minFileSize = 1024;
        constexpr uint32_t maxFileSize = 1024 * 1024;
        constexpr uint32_t minFileNum = 1;
        constexpr uint32_t maxFileNum = 10;
        constexpr size_t persisterTagLen = 10;
        constexpr size_t msgExtraBuffer = 20;
        constexpr int persisterHibernateMs = 10;
        constexpr char fillChar = 'A';
        constexpr uint16_t defaultMsgLevel = 1;
        constexpr uint16_t defaultMsgType = 1;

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

            size_t totalLen = sizeof(HilogMsg) + persisterTagLen + msgExtraBuffer;
            std::vector<uint8_t> buf(totalLen);
            HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
            msg->len = totalLen;
            msg->tagLen = persisterTagLen;
            msg->level = defaultMsgLevel;
            msg->type = defaultMsgType;
            std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), fillChar);
            buf[totalLen - 1] = 0;
            bool isFull = false;
            hilogBuffer.Insert(*msg, isFull);

            std::this_thread::sleep_for(std::chrono::milliseconds(persisterHibernateMs));
            HiviewDFX::LogPersistQueryResult result;
            persister->FillInfo(result);
            persister->Stop();
            persister->Deinit();
        }
    }

    void TestRotatorInit(HiviewDFX::LogPersisterRotator& rotator, FuzzDataProvider& fdp)
    {
        HiviewDFX::PersistRecoveryInfo info;
        if (memset_s(&info, sizeof(info), 0, sizeof(info)) != EOK) {
            return;
        }
        info.index = fdp.ConsumeIntegral<uint32_t>();
        info.msg.compressAlg = fdp.ConsumeIntegral<uint16_t>();
        std::string p = fdp.ConsumeRandomLengthString(FILE_PATH_MAX_LEN - 1);
        if (strncpy_s(info.msg.filePath, FILE_PATH_MAX_LEN, p.c_str(), FILE_PATH_MAX_LEN - 1) != EOK) {
            return;
        }
        info.msg.fileSize = fdp.ConsumeIntegral<uint32_t>();
        info.msg.fileNum = fdp.ConsumeIntegral<uint32_t>();
        info.msg.jobId = fdp.ConsumeIntegral<uint32_t>();

        // Fill LogFilter
        HiviewDFX::LogFilter& filter = info.msg.filter;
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

        rotator.Init(info, fdp.ConsumeBool());
    }

    void TestLogPersisterRotatorOneOp(HiviewDFX::LogPersisterRotator& rotator, FuzzDataProvider& fdp)
    {
        constexpr uint8_t maxRotatorOpType = 3;
        constexpr size_t maxRotatorDataLen = 1024;
        constexpr uint8_t opInit = 0;
        constexpr uint8_t opInput = 1;
        constexpr uint8_t opFinish = 2;
        constexpr uint8_t opSetIndex = 3;

        uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, maxRotatorOpType);
        switch (op) {
            case opInit: {
                TestRotatorInit(rotator, fdp);
                break;
            }
            case opInput: {
                std::string data = fdp.ConsumeRandomLengthString(maxRotatorDataLen);
                rotator.Input(data.c_str(), data.length());
                break;
            }
            case opFinish: {
                rotator.FinishInput();
                break;
            }
            case opSetIndex: {
                rotator.SetFileIndex(fdp.ConsumeIntegral<uint32_t>(), fdp.ConsumeBool());
                break;
            }
            default:
                break;
        }
    }

    void TestLogPersisterRotator(FuzzDataProvider& fdp)
    {
        constexpr uint8_t maxPathLen = 100;
        constexpr uint32_t maxRotatorFiles = 100;
        constexpr size_t maxSuffixLen = 10;
        constexpr int maxRotatorOpCount = 20;

        uint8_t length = fdp.ConsumeIntegralInRange<uint8_t>(1, maxPathLen);
        std::string logsPath = fdp.ConsumeRandomLengthString(length);
        uint32_t id = fdp.ConsumeIntegral<uint32_t>();
        uint32_t maxFiles = fdp.ConsumeIntegralInRange<uint32_t>(1, maxRotatorFiles);
        std::string suffix = fdp.ConsumeRandomLengthString(maxSuffixLen);

        HiviewDFX::LogPersisterRotator rotator(logsPath, id, maxFiles, suffix);

        int opCount = fdp.ConsumeIntegralInRange<int>(0, maxRotatorOpCount);
        for (int i = 0; i < opCount; ++i) {
            TestLogPersisterRotatorOneOp(rotator, fdp);
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    if (fdp.ConsumeBool()) {
        OHOS::TestLogPersister(fdp);
    } else {
        OHOS::TestLogPersisterRotator(fdp);
    }
    return 0;
}
