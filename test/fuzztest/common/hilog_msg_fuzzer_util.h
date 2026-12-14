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

#ifndef HILOG_MSG_FUZZER_UTIL_H
#define HILOG_MSG_FUZZER_UTIL_H

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_FUZZ_TAG_LEN = 48;
constexpr size_t MAX_FUZZ_CONTENT_LEN = 1024;
constexpr size_t MAX_FUZZ_MSG_COUNT = 10;
constexpr int MAX_QUERY_COUNT = 100;
constexpr uint32_t KNOWN_DOMAINS[] = {
    0x0, 0x1234, 0xFFFF, 0x10000, 0xD000000, 0xD000100, 0xD002C00, 0xD002D00, 0xD005700, 0xD0FFFFF,
};

struct HilogMsgParam {
    uint16_t type = LOG_CORE;
    uint16_t level = LOG_INFO;
    uint32_t domain = 0;
    uint32_t pid = 0;
    uint32_t monoSec = 0;
    std::string tag;
    std::string content;
};

inline uint32_t ConsumeDomain(FuzzedDataProvider &fdp)
{
    return fdp.ConsumeBool() ? fdp.PickValueInArray(KNOWN_DOMAINS) : fdp.ConsumeIntegral<uint32_t>();
}

inline HilogMsgParam ConsumeHilogMsgParam(FuzzedDataProvider &fdp)
{
    HilogMsgParam param;
    param.type = fdp.ConsumeIntegralInRange<uint16_t>(LOG_APP, LOG_TYPE_MAX);
    param.level = fdp.ConsumeIntegralInRange<uint16_t>(LOG_DEBUG, LOG_FATAL);
    param.domain = ConsumeDomain(fdp);
    param.pid = fdp.ConsumeIntegral<uint32_t>();
    param.monoSec = fdp.ConsumeIntegral<uint32_t>();
    param.tag = fdp.ConsumeRandomLengthString(MAX_FUZZ_TAG_LEN);
    param.content = fdp.ConsumeRandomLengthString(MAX_FUZZ_CONTENT_LEN);
    return param;
}

inline void FillHilogMsgTime(HilogMsg &msg)
{
    struct timespec ts = {};
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    msg.tv_sec = static_cast<uint32_t>(ts.tv_sec);
    msg.tv_nsec = static_cast<uint32_t>(ts.tv_nsec);
}

inline void FillHilogMsgHeader(HilogMsg &msg, const HilogMsgParam &param, size_t totalLen, size_t tagLen)
{
    msg.len = static_cast<uint16_t>(totalLen);
    msg.type = param.type;
    msg.level = param.level;
    msg.tagLen = static_cast<uint16_t>(tagLen);
    msg.mono_sec = param.monoSec;
    msg.pid = param.pid;
    msg.tid = param.pid;
    msg.domain = param.domain;
    FillHilogMsgTime(msg);
}

inline std::vector<char> BuildHilogMsg(const HilogMsgParam &param)
{
    size_t tagLen = param.tag.size() + 1;
    size_t contentLen = param.content.size() + 1;
    std::vector<char> buffer(sizeof(HilogMsg) + tagLen + contentLen, '\0');
    HilogMsg *msg = reinterpret_cast<HilogMsg *>(buffer.data());
    FillHilogMsgHeader(*msg, param, buffer.size(), tagLen);
    std::copy(param.tag.begin(), param.tag.end(), msg->tag);
    std::copy(param.content.begin(), param.content.end(), msg->tag + tagLen);
    return buffer;
}

inline const HilogMsg &AsHilogMsg(const std::vector<char> &buffer)
{
    return *reinterpret_cast<const HilogMsg *>(buffer.data());
}

inline std::vector<HilogMsgParam> InsertFuzzMsgs(FuzzedDataProvider &fdp, HilogBuffer &buffer)
{
    std::vector<HilogMsgParam> params;
    size_t count = fdp.ConsumeIntegralInRange<size_t>(1, MAX_FUZZ_MSG_COUNT);
    for (size_t i = 0; i < count && fdp.remaining_bytes() > 0; i++) {
        std::vector<char> msg = BuildHilogMsg(params.emplace_back(ConsumeHilogMsgParam(fdp)));
        bool isFull = false;
        buffer.Insert(AsHilogMsg(msg), isFull);
    }
    return params;
}

inline LogFilter MakePassAllFilter()
{
    LogFilter filter = {};
    filter.types = UINT16_MAX;
    filter.levels = UINT16_MAX;
    return filter;
}

inline void QueryAll(HilogBuffer &buffer, const LogFilter &filter, int tailCount = 0)
{
    HilogBuffer::ReaderId readerId = buffer.CreateBufReader([]() {});
    for (int i = 0; i < MAX_QUERY_COUNT; i++) {
        if (!buffer.Query(filter, readerId, tailCount).has_value()) {
            break;
        }
    }
    buffer.RemoveBufReader(readerId);
}
} // namespace HiviewDFX
} // namespace OHOS
#endif // HILOG_MSG_FUZZER_UTIL_H
