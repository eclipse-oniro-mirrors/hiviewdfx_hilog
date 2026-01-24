/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#include "cmd_executor.h"
#include "flow_control.h"
#include "kmsg_parser.h"
#include "log_buffer.h"
#include "log_collector.h"
#include "log_compress.h"
#include "log_domains.h"
#include "log_filter.h"
#include "log_kmsg.h"
#include "log_persister_rotator.h"
#include "log_persister.h"
#include "log_stats.h"
#include "service_controller.h"
#include "LXJhilog_fuzzer.h"
#include "securec.h"

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include <memory>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>



namespace FuzzUtil {

class FuzzDataProvider {
public:
    FuzzDataProvider(const uint8_t* data, size_t size)
        : dataPtr(data), remainingBytes(size) {}

    template <typename T>
    T ConsumeIntegral()
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        T value = 0;
        size_t bytesToConsume = sizeof(T);
        if (bytesToConsume > remainingBytes) {
            bytesToConsume = remainingBytes;
        }
        if (bytesToConsume > 0) {
            if (memcpy_s(&value, sizeof(value), dataPtr, bytesToConsume) != EOK) {
                return 0;
            }
            Advance(bytesToConsume);
        }
        return value;
    }

    template <typename T>
    T ConsumeIntegralInRange(T min, T max)
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        if (min > max) {
            return min;
        }
        T range = max - min;
        T value = ConsumeIntegral<T>();
        if (range == std::numeric_limits<T>::max()) {
            return min + value;
        }
        return min + (value % (range + 1));
    }

    bool ConsumeBool()
    {
        constexpr uint8_t mod = 2;
        return (ConsumeIntegral<uint8_t>() % mod) != 0;
    }

    std::string ConsumeBytesAsString(size_t length)
    {
        size_t bytesToConsume = std::min(length, remainingBytes);
        std::string result(reinterpret_cast<const char*>(dataPtr), bytesToConsume);
        Advance(bytesToConsume);
        return result;
    }

    std::string ConsumeRandomLengthString(size_t maxLength)
    {
        return ConsumeBytesAsString(ConsumeIntegralInRange<size_t>(0, maxLength));
    }

    std::string ConsumeRemainingBytesAsString()
    {
        return ConsumeBytesAsString(remainingBytes);
    }

    template <typename T>
    std::vector<T> ConsumeRemainingBytesAsVector()
    {
        std::vector<T> result;
        size_t numElements = remainingBytes / sizeof(T);
        if (numElements > 0) {
            const T* start = reinterpret_cast<const T*>(dataPtr);
            result.assign(start, start + numElements);
            Advance(numElements * sizeof(T));
        }
        return result;
    }

    size_t GetRemainingBytes() const
    {
        return remainingBytes;
    }

private:
    const uint8_t* dataPtr;
    size_t remainingBytes;

    void Advance(size_t bytes)
    {
        dataPtr += bytes;
        remainingBytes -= bytes;
    }
};

}

namespace OHOS {
    using namespace FuzzUtil;

    constexpr uint8_t MIN_API_CHOICE = 0;
    constexpr uint8_t MAX_API_CHOICE = 11;

    constexpr uint8_t TEST_HILOG_BUFFER = 0;
    constexpr uint8_t TEST_CMD_EXECUTOR = 1;
    constexpr uint8_t TEST_LOG_COLLECTOR = 2;
    constexpr uint8_t TEST_SERVICE_CONTROLLER = 3;
    constexpr uint8_t TEST_LOG_FILTER = 4;
    constexpr uint8_t TEST_LOG_PERSISTER = 5;
    constexpr uint8_t TEST_LOG_PERSISTER_ROTATOR = 6;
    constexpr uint8_t TEST_LOG_KMSG = 7;
    constexpr uint8_t TEST_KMSG_PARSER = 8;
    constexpr uint8_t TEST_LOG_COMPRESS = 9;
    constexpr uint8_t TEST_LOG_DOMAINS = 10;
    constexpr uint8_t TEST_LOG_STATS = 11;

    void TestHilogBuffer(FuzzDataProvider& fdp)
    {
        constexpr int MAX_BUFFER_OP_COUNT = 50;
        constexpr uint8_t MAX_BUFFER_OP_TYPE = 5;
        constexpr uint16_t MAX_CONTENT_LEN = 100;
        constexpr int MAX_QUERY_TAIL = 100;
        constexpr uint8_t OP_INSERT = 0;
        constexpr uint8_t OP_QUERY = 1;
        constexpr uint8_t OP_DELETE = 2;
        constexpr uint8_t OP_BUFF_LEN = 3;
        constexpr uint8_t OP_COUNT_LOG = 4;
        constexpr uint8_t OP_STATS = 5;

        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);

        hilogBuffer.InitBuffHead();
        hilogBuffer.InitBuffLen();

        int opCount = fdp.ConsumeIntegralInRange<int>(0, MAX_BUFFER_OP_COUNT);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_BUFFER_OP_TYPE);
            switch (op) {
                case OP_INSERT: {
                    uint16_t tagLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
                    uint16_t contentLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_CONTENT_LEN);
                    size_t totalLen = sizeof(HilogMsg) + tagLen + contentLen;
                    std::vector<uint8_t> buf(totalLen);
                    HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                    msg->len = totalLen;
                    msg->version = 0;
                    msg->type = fdp.ConsumeIntegral<uint16_t>();
                    msg->level = fdp.ConsumeIntegral<uint16_t>();
                    msg->tagLen = tagLen;
                    msg->tv_sec = fdp.ConsumeIntegral<uint32_t>();
                    msg->tv_nsec = fdp.ConsumeIntegral<uint32_t>();
                    msg->mono_sec = fdp.ConsumeIntegral<uint32_t>();
                    msg->pid = fdp.ConsumeIntegral<uint32_t>();
                    msg->tid = fdp.ConsumeIntegral<uint32_t>();
                    msg->domain = fdp.ConsumeIntegral<uint32_t>();
                    
                    std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
                    buf[sizeof(HilogMsg) + tagLen - 1] = '\0';
                    buf[totalLen - 1] = '\0';

                    bool isFull = false;
                    hilogBuffer.Insert(*msg, isFull);
                    break;
                }
                case OP_QUERY: {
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

                    HiviewDFX::HilogBuffer::ReaderId id = (HiviewDFX::HilogBuffer::ReaderId)&hilogBuffer;
                    hilogBuffer.Query(filter, id, fdp.ConsumeIntegralInRange<int>(0, MAX_QUERY_TAIL));
                    break;
                }
                case OP_DELETE: {
                    hilogBuffer.Delete(fdp.ConsumeIntegral<uint16_t>());
                    break;
                }
                case OP_BUFF_LEN: {
                    uint16_t type = fdp.ConsumeIntegral<uint16_t>();
                    hilogBuffer.GetBuffLen(type);
                    hilogBuffer.SetBuffLen(type, fdp.ConsumeIntegral<uint64_t>());
                    break;
                }
                case OP_COUNT_LOG: {
                    HiviewDFX::StatsInfo info;
                    info.level = fdp.ConsumeIntegral<uint16_t>();
                    info.type = fdp.ConsumeIntegral<uint16_t>();
                    info.len = fdp.ConsumeIntegral<uint16_t>();
                    info.dropped = fdp.ConsumeIntegral<uint16_t>();
                    info.domain = fdp.ConsumeIntegral<uint32_t>();
                    info.pid = fdp.ConsumeIntegral<uint32_t>();
                    info.tv_sec = fdp.ConsumeIntegral<uint32_t>();
                    info.tv_nsec = fdp.ConsumeIntegral<uint32_t>();
                    info.mono_sec = fdp.ConsumeIntegral<uint32_t>();
                    constexpr size_t COUNT_LOG_TAG_LEN = 16;
                    info.tag = fdp.ConsumeRandomLengthString(COUNT_LOG_TAG_LEN);
                    hilogBuffer.CountLog(info);
                    break;
                }
                case OP_STATS: {
                    hilogBuffer.GetStatsInfo();
                    if (fdp.ConsumeBool()) {
                        hilogBuffer.ResetStats();
                    }
                    break;
                }
                default: {
                    break;
                }
            }
        }
    }

    void TestCmdExecutor(FuzzDataProvider& fdp)
    {
        constexpr int MAX_CMD_COUNT = 10;
        constexpr size_t MAX_SOCK_NAME_LEN = 20;

        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
        HiviewDFX::HilogBuffer kmsgBuffer(isSupportSkipLog); // Use hilog buffer for test for kmsg
        HiviewDFX::LogCollector logCollector(hilogBuffer);
        HiviewDFX::CmdList cmdList;
        
        int cmdCount = fdp.ConsumeIntegralInRange<int>(0, MAX_CMD_COUNT);
        for (int i = 0; i < cmdCount; ++i) {
            cmdList.push_back((IoctlCmd)fdp.ConsumeIntegral<uint8_t>());
        }

        std::string sockName = fdp.ConsumeRandomLengthString(MAX_SOCK_NAME_LEN);
        if (sockName.empty()) {
            sockName = "fuzz_sock";
        }
        HiviewDFX::CmdExecutor executor(logCollector, hilogBuffer, kmsgBuffer, cmdList, sockName);
    }

    void TestLogCollector(FuzzDataProvider& fdp)
    {
        constexpr int MAX_COLLECTOR_OP_COUNT = 20;
        constexpr uint8_t MAX_COLLECTOR_OP_TYPE = 2;
        constexpr uint16_t MAX_COLLECTOR_CONTENT_LEN = 100;
        constexpr uint8_t OP_INSERT_LOG = 0;
        constexpr uint8_t OP_FLOW_CONTROL = 1;
        constexpr uint8_t OP_DEBUGGABLE = 2;

        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
        HiviewDFX::LogCollector logCollector(hilogBuffer);

        int opCount = fdp.ConsumeIntegralInRange<int>(0, MAX_COLLECTOR_OP_COUNT);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_COLLECTOR_OP_TYPE);
            switch (op) {
                case OP_INSERT_LOG: {
                    uint16_t tagLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
                    uint16_t contentLen = fdp.ConsumeIntegralInRange<uint16_t>(1, MAX_COLLECTOR_CONTENT_LEN);
                    size_t totalLen = sizeof(HilogMsg) + tagLen + contentLen;
                    std::vector<uint8_t> buf(totalLen);
                    HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                    msg->len = totalLen;
                    msg->version = 0;
                    msg->type = fdp.ConsumeIntegral<uint16_t>();
                    msg->level = fdp.ConsumeIntegral<uint16_t>();
                    msg->tagLen = tagLen;
                    msg->tv_sec = fdp.ConsumeIntegral<uint32_t>();
                    msg->tv_nsec = fdp.ConsumeIntegral<uint32_t>();
                    msg->mono_sec = fdp.ConsumeIntegral<uint32_t>();
                    msg->pid = fdp.ConsumeIntegral<uint32_t>();
                    msg->tid = fdp.ConsumeIntegral<uint32_t>();
                    msg->domain = fdp.ConsumeIntegral<uint32_t>();
                    
                    std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
                    buf[sizeof(HilogMsg) + tagLen - 1] = '\0';
                    buf[totalLen - 1] = '\0';

                    logCollector.InsertLogToBuffer(*msg);
                    break;
                }
                case OP_FLOW_CONTROL: {
                    logCollector.SetLogFlowControl(fdp.ConsumeBool());
                    break;
                }
                case OP_DEBUGGABLE: {
                    logCollector.SetDebuggable(fdp.ConsumeBool());
                    break;
                }
            }
        }
    }

    void TestServiceController(FuzzDataProvider& fdp)
    {
        constexpr int SERVICE_CTRL_HIBERNATE_MS = 10;
        bool isSupportSkipLog = fdp.ConsumeBool();
        HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
        HiviewDFX::HilogBuffer kmsgBuffer(isSupportSkipLog);
        HiviewDFX::LogCollector logCollector(hilogBuffer);
        
        int fds[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) != 0) {
            return;
        }
        
        std::unique_ptr<HiviewDFX::Socket> serverSocket = std::make_unique<HiviewDFX::Socket>(SOCK_SEQPACKET);
        serverSocket->SetHandler(fds[0]);
        
        std::string sockName = "fuzz_socket"; 
        HiviewDFX::ServiceController serviceController(std::move(serverSocket), logCollector, hilogBuffer, kmsgBuffer);
        
        HiviewDFX::CmdList cmdList;
        cmdList.push_back(IoctlCmd::OUTPUT_RQST);
        cmdList.push_back(IoctlCmd::PERSIST_START_RQST);
        cmdList.push_back(IoctlCmd::PERSIST_STOP_RQST);
        cmdList.push_back(IoctlCmd::PERSIST_QUERY_RQST);
        cmdList.push_back(IoctlCmd::PERSIST_REFRESH_RQST);
        cmdList.push_back(IoctlCmd::BUFFERSIZE_GET_RQST);
        cmdList.push_back(IoctlCmd::BUFFERSIZE_SET_RQST);
        cmdList.push_back(IoctlCmd::STATS_QUERY_RQST);
        cmdList.push_back(IoctlCmd::STATS_CLEAR_RQST);
        cmdList.push_back(IoctlCmd::DOMAIN_FLOWCTRL_RQST);
        cmdList.push_back(IoctlCmd::LOG_REMOVE_RQST);
        cmdList.push_back(IoctlCmd::KMSG_ENABLE_RQST);
        
        std::atomic<bool> stopLoop = false;
        std::thread serverThread([&serviceController, &stopLoop, &cmdList](){
            serviceController.CommunicationLoop(stopLoop, cmdList);
        });
        
        std::vector<uint8_t> data = fdp.ConsumeRemainingBytesAsVector<uint8_t>();
        if (!data.empty()) {
            write(fds[1], data.data(), data.size());
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(SERVICE_CTRL_HIBERNATE_MS));
        stopLoop = true;
        close(fds[1]); 
        if (serverThread.joinable()) {
            serverThread.join();
        }
    }

    void TestLogFilter(FuzzDataProvider& fdp)
    {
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

        std::string regex = fdp.ConsumeRandomLengthString(MAX_REGEX_STR_LEN - 1);
        if (strncpy_s(filter.regex, MAX_REGEX_STR_LEN, regex.c_str(), MAX_REGEX_STR_LEN - 1) != EOK) {
            return;
        }
        
        filter.Print();
    }

    void TestLogPersister(FuzzDataProvider& fdp)
    {
        constexpr uint32_t MIN_FILE_SIZE = 1024;
        constexpr uint32_t MAX_FILE_SIZE = 1024 * 1024;
        constexpr uint32_t MIN_FILE_NUM = 1;
        constexpr uint32_t MAX_FILE_NUM = 10;
        constexpr size_t PERSISTER_TAG_LEN = 10;
        constexpr size_t MSG_EXTRA_BUFFER = 20;
        constexpr int PERSISTER_HIBERNATE_MS = 10;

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
            info.msg.fileSize = fdp.ConsumeIntegralInRange<uint32_t>(MIN_FILE_SIZE, MAX_FILE_SIZE);
            info.msg.fileNum = fdp.ConsumeIntegralInRange<uint32_t>(MIN_FILE_NUM, MAX_FILE_NUM);
            info.msg.jobId = fdp.ConsumeIntegral<uint32_t>();
            
            persister->Init(info, false);
            persister->Start();
            
            size_t totalLen = sizeof(HilogMsg) + PERSISTER_TAG_LEN + MSG_EXTRA_BUFFER;
            std::vector<uint8_t> buf(totalLen);
            HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
            msg->len = totalLen;
            msg->tagLen = PERSISTER_TAG_LEN;
            msg->level = 1;
            msg->type = 1;
            std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
            buf[totalLen - 1] = 0;
            bool isFull = false;
            hilogBuffer.Insert(*msg, isFull);
            
            std::this_thread::sleep_for(std::chrono::milliseconds(PERSISTER_HIBERNATE_MS));
            HiviewDFX::LogPersistQueryResult result;
            persister->FillInfo(result);
            persister->Stop();
            persister->Deinit();
        }
    }

    void TestLogPersisterRotator(FuzzDataProvider& fdp)
    {
        constexpr uint8_t MAX_PATH_LEN = 100;
        constexpr uint32_t MAX_ROTATOR_FILES = 100;
        constexpr size_t MAX_SUFFIX_LEN = 10;
        constexpr int MAX_ROTATOR_OP_COUNT = 20;
        constexpr uint8_t MAX_ROTATOR_OP_TYPE = 3;
        constexpr size_t MAX_ROTATOR_DATA_LEN = 1024;
        constexpr uint8_t OP_INIT = 0;
        constexpr uint8_t OP_INPUT = 1;
        constexpr uint8_t OP_FINISH = 2;
        constexpr uint8_t OP_SET_INDEX = 3;

        uint8_t length = fdp.ConsumeIntegralInRange<uint8_t>(1, MAX_PATH_LEN);
        std::string logsPath = fdp.ConsumeRandomLengthString(length);
        uint32_t id = fdp.ConsumeIntegral<uint32_t>();
        uint32_t maxFiles = fdp.ConsumeIntegralInRange<uint32_t>(1, MAX_ROTATOR_FILES);
        std::string suffix = fdp.ConsumeRandomLengthString(MAX_SUFFIX_LEN);
        
        HiviewDFX::LogPersisterRotator rotator(logsPath, id, maxFiles, suffix);
        
        int opCount = fdp.ConsumeIntegralInRange<int>(0, MAX_ROTATOR_OP_COUNT);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_ROTATOR_OP_TYPE);
            switch (op) {
                case OP_INIT: {
                    HiviewDFX::PersistRecoveryInfo info;
                    if (memset_s(&info, sizeof(info), 0, sizeof(info)) != EOK) {
                        continue;
                    }
                    info.index = fdp.ConsumeIntegral<uint32_t>();
                    info.msg.compressAlg = fdp.ConsumeIntegral<uint16_t>();
                    std::string p = fdp.ConsumeRandomLengthString(FILE_PATH_MAX_LEN - 1);
                    if (strncpy_s(info.msg.filePath, FILE_PATH_MAX_LEN, p.c_str(), FILE_PATH_MAX_LEN - 1) != EOK) {
                        continue;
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
                    break;
                }
                case OP_INPUT: {
                    std::string data = fdp.ConsumeRandomLengthString(MAX_ROTATOR_DATA_LEN);
                    rotator.Input(data.c_str(), data.length());
                    break;
                }
                case OP_FINISH: {
                    rotator.FinishInput();
                    break;
                }
                case OP_SET_INDEX: {
                     rotator.SetFileIndex(fdp.ConsumeIntegral<uint32_t>(), fdp.ConsumeBool());
                     break;
                }
            }
        }
    }

    void TestLogKmsg(FuzzDataProvider& fdp)
    {
        constexpr int MAX_KMSG_OP_COUNT = 10;
        constexpr uint8_t MAX_KMSG_OP_TYPE = 2;
        constexpr uint8_t OP_START_STOP = 0;
        constexpr uint8_t OP_READ_KMSG = 1;

        static HiviewDFX::HilogBuffer* sharedBuffer = nullptr;
        if (!sharedBuffer) {
            sharedBuffer = new HiviewDFX::HilogBuffer(false);
            sharedBuffer->InitBuffHead();
            sharedBuffer->InitBuffLen();
        }
        
        HiviewDFX::LogKmsg& logKmsg = HiviewDFX::LogKmsg::GetInstance(*sharedBuffer);
        
        int opCount = fdp.ConsumeIntegralInRange<int>(0, MAX_KMSG_OP_COUNT);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_KMSG_OP_TYPE);
            switch (op) {
                case OP_START_STOP: {
                     logKmsg.Start();
                     logKmsg.Stop();
                     break;
                }
                case OP_READ_KMSG: {
                     HiviewDFX::KmsgParser parser;
                     logKmsg.LinuxReadOneKmsg(parser);
                     break;
                }
                default:
                     break;
            }
        }
    }

    void TestKmsgParser(FuzzDataProvider& fdp)
    {
        std::vector<char> kmsgBuffer = fdp.ConsumeRemainingBytesAsVector<char>();
        if (kmsgBuffer.empty()) {
            std::string dummy = "<6>[    0.000000] Test kernel log message";
            kmsgBuffer.assign(dummy.begin(), dummy.end());
        }
        HiviewDFX::KmsgParser::ParseKmsg(kmsgBuffer);
    }

    void TestLogCompress(FuzzDataProvider& fdp)
    {
        constexpr size_t MAX_COMPRESS_TYPE_LEN = 20;

        uint16_t typeVal = fdp.ConsumeIntegral<uint16_t>();
        HiviewDFX::LogCompress::CompressType2Str(typeVal);
        
        std::string typeStr = fdp.ConsumeRandomLengthString(MAX_COMPRESS_TYPE_LEN);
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
        
        HiviewDFX::NoneCompress noneCompress;
        noneCompress.Compress(inBuf, outBuf);
        
        HiviewDFX::ZlibCompress zlibCompress;
        zlibCompress.Compress(inBuf, outBuf);
        
        HiviewDFX::ZstdCompress zstdCompress;
        zstdCompress.Compress(inBuf, outBuf);
    }
    
    void TestLogDomains(FuzzDataProvider& fdp)
    {
        uint16_t type = fdp.ConsumeIntegral<uint16_t>();
        uint32_t domain = fdp.ConsumeIntegral<uint32_t>();
        HiviewDFX::IsValidDomain((LogType)type, domain);
    }

    void TestLogStats(FuzzDataProvider& fdp)
    {
        constexpr int MAX_STATS_OP_COUNT = 20;
        constexpr uint8_t MAX_STATS_OP_TYPE = 3;
        constexpr size_t MAX_STATS_TAG_LEN = 16;
        constexpr uint8_t OP_STATS_COUNT = 0;
        constexpr uint8_t OP_STATS_RESET = 1;
        constexpr uint8_t OP_STATS_GET = 2;

        HiviewDFX::LogStats stats;
        
        int opCount = fdp.ConsumeIntegralInRange<int>(0, MAX_STATS_OP_COUNT);
        for (int i = 0; i < opCount; ++i) {
            uint8_t op = fdp.ConsumeIntegralInRange<uint8_t>(0, MAX_STATS_OP_TYPE);
            switch (op) {
                case OP_STATS_COUNT: {
                    HiviewDFX::StatsInfo info;
                    info.level = fdp.ConsumeIntegral<uint16_t>();
                    info.type = fdp.ConsumeIntegral<uint16_t>();
                    info.len = fdp.ConsumeIntegral<uint16_t>();
                    info.dropped = fdp.ConsumeIntegral<uint16_t>();
                    info.domain = fdp.ConsumeIntegral<uint32_t>();
                    info.pid = fdp.ConsumeIntegral<uint32_t>();
                    info.tv_sec = fdp.ConsumeIntegral<uint32_t>();
                    info.tv_nsec = fdp.ConsumeIntegral<uint32_t>();
                    info.mono_sec = fdp.ConsumeIntegral<uint32_t>();
                    info.tag = fdp.ConsumeRandomLengthString(MAX_STATS_TAG_LEN);
                    stats.Count(info);
                    break;
                }
                case OP_STATS_RESET: {
                    if (fdp.ConsumeBool()) {
                        stats.Reset();
                    }
                    stats.Print();
                    break;
                }
                case OP_STATS_GET: {
                    stats.GetDomainTable();
                    stats.GetPidTable();
                    stats.GetBeginTs();
                    stats.GetBeginMono();
                    
                    uint32_t lines[LevelNum];
                    stats.GetTotalLines(lines);
                    
                    uint64_t lens[LevelNum];
                    stats.GetTotalLens(lens);
                    
                    stats.IsEnable();
                    stats.IsTagEnable();
                    
                    {
                        auto lock = stats.GetLock();
                    }
                    break;
                }
            }
        }
    }

    bool DoTestHilogdApi(FuzzDataProvider& fdp)
    {
        uint8_t apiChoice = fdp.ConsumeIntegralInRange<uint8_t>(MIN_API_CHOICE, MAX_API_CHOICE);
        switch (apiChoice) {
            case TEST_HILOG_BUFFER:
                TestHilogBuffer(fdp);
                break;
            case TEST_CMD_EXECUTOR:
                TestCmdExecutor(fdp);
                break;
            case TEST_LOG_COLLECTOR:
                TestLogCollector(fdp);
                break;
            case TEST_SERVICE_CONTROLLER:
                TestServiceController(fdp);
                break;
            case TEST_LOG_FILTER:
                TestLogFilter(fdp);
                break;
            case TEST_LOG_PERSISTER:
                TestLogPersister(fdp);
                break;
            case TEST_LOG_PERSISTER_ROTATOR:
                TestLogPersisterRotator(fdp);
                break;
            case TEST_LOG_KMSG:
                TestLogKmsg(fdp);
                break;
            case TEST_KMSG_PARSER:
                TestKmsgParser(fdp);
                break;
            case TEST_LOG_COMPRESS:
                TestLogCompress(fdp);
                break;
            case TEST_LOG_DOMAINS:
                TestLogDomains(fdp);
                break;
            case TEST_LOG_STATS:
                TestLogStats(fdp);
                break;
            default:
                break;
        }
        return true;
    }

    bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        FuzzDataProvider fdp(data, size);
        DoTestHilogdApi(fdp);
        return true;
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}

