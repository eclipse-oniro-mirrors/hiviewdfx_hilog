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
    T consumeIntegral()
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        T value = 0;
        size_t bytesToConsume = sizeof(T);
        if (bytesToConsume > remainingBytes) {
            bytesToConsume = remainingBytes;
        }
        if (bytesToConsume > 0) {
            memcpy_s(&value, sizeof(value), dataPtr, bytesToConsume);
            advance(bytesToConsume);
        }
        return value;
    }

    template <typename T>
    T consumeIntegralInRange(T min, T max)
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        if (min > max) {
            return min;
        }
        T range = max - min;
        T value = consumeIntegral<T>();
        if (range == std::numeric_limits<T>::max()) {
            return min + value;
        }
        return min + (value % (range + 1));
    }

    bool consumeBool()
    {
        return (consumeIntegral<uint8_t>() % 2) != 0;
    }

    std::string consumeBytesAsString(size_t length)
    {
        size_t bytesToConsume = std::min(length, remainingBytes);
        std::string result(reinterpret_cast<const char*>(dataPtr), bytesToConsume);
        advance(bytesToConsume);
        return result;
    }

    std::string consumeRandomLengthString(size_t maxLength)
    {
        return consumeBytesAsString(consumeIntegralInRange<size_t>(0, maxLength));
    }

    std::string consumeRemainingBytesAsString()
    {
        return consumeBytesAsString(remainingBytes);
    }

    template <typename T>
    std::vector<T> consumeRemainingBytesAsVector()
    {
        std::vector<T> result;
        size_t numElements = remainingBytes / sizeof(T);
        if (numElements > 0) {
            const T* start = reinterpret_cast<const T*>(dataPtr);
            result.assign(start, start + numElements);
            advance(numElements * sizeof(T));
        }
        return result;
    }

    size_t getRemainingBytes() const
    {
        return remainingBytes;
    }

private:
    const uint8_t* dataPtr;
    size_t remainingBytes;

    void advance(size_t bytes)
    {
        dataPtr += bytes;
        remainingBytes -= bytes;
    }
};

}

namespace OHOS {
    using namespace FuzzUtil;

    bool DoTestHilogdApi(FuzzDataProvider& fdp)
    {
        // Define constants avoiding magic numbers
        constexpr uint8_t minApiChoice = 0;
        constexpr uint8_t maxApiChoice = 11;
        
        constexpr uint8_t testHilogBuffer = 0;
        constexpr uint8_t testCmdExecutor = 1;
        constexpr uint8_t testLogCollector = 2;
        constexpr uint8_t testServiceController = 3;
        constexpr uint8_t testLogFilter = 4;
        constexpr uint8_t testLogPersister = 5;
        constexpr uint8_t testLogPersisterRotator = 6;
        constexpr uint8_t testLogKmsg = 7;
        constexpr uint8_t testKmsgParser = 8;
        constexpr uint8_t testLogCompress = 9;
        constexpr uint8_t testLogDomains = 10;
        constexpr uint8_t testLogStats = 11;

        // Case 0: HilogBuffer
        constexpr int maxBufferOpCount = 50;
        constexpr uint8_t maxBufferOpType = 5;
        constexpr uint16_t maxContentLen = 100;
        constexpr int maxQueryTail = 100;
        constexpr uint8_t opInsert = 0;
        constexpr uint8_t opQuery = 1;
        constexpr uint8_t opDelete = 2;
        constexpr uint8_t opBuffLen = 3;
        constexpr uint8_t opCountLog = 4;
        constexpr uint8_t opStats = 5;

        // Case 1: CmdExecutor
        constexpr int maxCmdCount = 10;
        constexpr size_t maxSockNameLen = 20;

        // Case 2: LogCollector
        constexpr int maxCollectorOpCount = 20;
        constexpr uint8_t maxCollectorOpType = 2;
        constexpr uint16_t maxCollectorContentLen = 100;
        constexpr uint8_t opInsertLog = 0;
        constexpr uint8_t opFlowControl = 1;
        constexpr uint8_t opDebuggable = 2;

        // Case 3: ServiceController
        constexpr int serviceCtrlHibernateMs = 10;

        // Case 5: LogPersister
        constexpr uint32_t minFileSize = 1024;
        constexpr uint32_t maxFileSize = 1024 * 1024;
        constexpr uint32_t minFileNum = 1;
        constexpr uint32_t maxFileNum = 10;
        constexpr size_t persisterTagLen = 10;
        constexpr size_t msgExtraBuffer = 20;
        constexpr int persisterHibernateMs = 10;
        
        // Case 6: LogPersisterRotator
        constexpr uint8_t maxPathLen = 100;
        constexpr uint32_t maxRotatorFiles = 100;
        constexpr size_t maxSuffixLen = 10;
        constexpr int maxRotatorOpCount = 20;
        constexpr uint8_t maxRotatorOpType = 3;
        constexpr size_t maxRotatorDataLen = 1024;
        constexpr uint8_t opInit = 0;
        constexpr uint8_t opInput = 1;
        constexpr uint8_t opFinish = 2;
        constexpr uint8_t opSetIndex = 3;

        // Case 7: LogKmsg
        constexpr int maxKmsgOpCount = 10;
        constexpr uint8_t maxKmsgOpType = 2;
        constexpr uint8_t opStartStop = 0;
        constexpr uint8_t opReadKmsg = 1;

        // Case 9: LogCompress
        constexpr size_t maxCompressTypeLen = 20;
        
        // Case 11: LogStats
        constexpr int maxStatsOpCount = 20;
        constexpr uint8_t maxStatsOpType = 3;
        constexpr size_t maxStatsTagLen = 16;
        constexpr uint8_t opStatsCount = 0;
        constexpr uint8_t opStatsReset = 1;
        constexpr uint8_t opStatsGet = 2;

        uint8_t apiChoice = fdp.consumeIntegralInRange<uint8_t>(minApiChoice, maxApiChoice);
        switch(apiChoice){
            case testHilogBuffer:{
                // Test HilogBuffer
                bool isSupportSkipLog = fdp.consumeBool();
                HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);

                hilogBuffer.InitBuffHead();
                hilogBuffer.InitBuffLen();

                int opCount = fdp.consumeIntegralInRange<int>(0, maxBufferOpCount);
                for(int i = 0; i < opCount; ++i) {
                    uint8_t op = fdp.consumeIntegralInRange<uint8_t>(0, maxBufferOpType);
                    switch(op) {
                        case opInsert: { // Insert
                            uint16_t tagLen = fdp.consumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
                            uint16_t contentLen = fdp.consumeIntegralInRange<uint16_t>(1, maxContentLen);
                            size_t totalLen = sizeof(HilogMsg) + tagLen + contentLen;
                            std::vector<uint8_t> buf(totalLen);
                            HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                            msg->len = totalLen;
                            msg->version = 0;
                            msg->type = fdp.consumeIntegral<uint16_t>();
                            msg->level = fdp.consumeIntegral<uint16_t>();
                            msg->tagLen = tagLen;
                            msg->tv_sec = fdp.consumeIntegral<uint32_t>();
                            msg->tv_nsec = fdp.consumeIntegral<uint32_t>();
                            msg->mono_sec = fdp.consumeIntegral<uint32_t>();
                            msg->pid = fdp.consumeIntegral<uint32_t>();
                            msg->tid = fdp.consumeIntegral<uint32_t>();
                            msg->domain = fdp.consumeIntegral<uint32_t>();
                            
                            std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
                            buf[sizeof(HilogMsg) + tagLen - 1] = '\0';
                            buf[totalLen - 1] = '\0';

                            bool isFull = false;
                            hilogBuffer.Insert(*msg, isFull);
                            break;
                        }
                        case opQuery: { // Query
                            HiviewDFX::LogFilter filter;
                            memset_s(&filter, sizeof(HiviewDFX::LogFilter), 0, sizeof(HiviewDFX::LogFilter));
                            filter.types = fdp.consumeIntegral<uint16_t>();
                            filter.levels = fdp.consumeIntegral<uint16_t>();
                            filter.blackDomain = fdp.consumeBool();
                            filter.domainCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_DOMAINS);
                            for(int k=0; k < filter.domainCount; ++k) filter.domains[k] = fdp.consumeIntegral<uint32_t>();
                            
                            filter.blackTag = fdp.consumeBool();
                            filter.tagCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_TAGS);
                            for(int k=0; k < filter.tagCount; ++k) {
                                std::string t = fdp.consumeRandomLengthString(MAX_TAG_LEN - 1);
                                strncpy_s(filter.tags[k], MAX_TAG_LEN, t.c_str(), MAX_TAG_LEN - 1);
                            }

                            filter.blackPid = fdp.consumeBool();
                            filter.pidCount = fdp.consumeIntegralInRange<int>(0, MAX_PIDS);
                            for(int k=0; k < filter.pidCount; ++k) filter.pids[k] = fdp.consumeIntegral<uint32_t>();

                            HiviewDFX::HilogBuffer::ReaderId id = (HiviewDFX::HilogBuffer::ReaderId)&hilogBuffer;
                            hilogBuffer.Query(filter, id, fdp.consumeIntegralInRange<int>(0, maxQueryTail));
                            break;
                        }
                        case opDelete: { // Delete
                            hilogBuffer.Delete(fdp.consumeIntegral<uint16_t>());
                            break;
                        }
                        case opBuffLen: { // Set/Get BuffLen
                            uint16_t type = fdp.consumeIntegral<uint16_t>();
                            hilogBuffer.GetBuffLen(type);
                            hilogBuffer.SetBuffLen(type, fdp.consumeIntegral<uint64_t>());
                            break;
                        }
                        case opCountLog: { // CountLog
                            HiviewDFX::StatsInfo info;
                            info.level = fdp.consumeIntegral<uint16_t>();
                            info.type = fdp.consumeIntegral<uint16_t>();
                            info.len = fdp.consumeIntegral<uint16_t>();
                            info.dropped = fdp.consumeIntegral<uint16_t>();
                            info.domain = fdp.consumeIntegral<uint32_t>();
                            info.pid = fdp.consumeIntegral<uint32_t>();
                            info.tv_sec = fdp.consumeIntegral<uint32_t>();
                            info.tv_nsec = fdp.consumeIntegral<uint32_t>();
                            info.mono_sec = fdp.consumeIntegral<uint32_t>();
                            info.tag = fdp.consumeRandomLengthString(16);
                            hilogBuffer.CountLog(info);
                            break;
                        }
                        case opStats: { // Stats
                            hilogBuffer.GetStatsInfo();
                            if(fdp.consumeBool()) hilogBuffer.ResetStats();
                            break;
                        }
                    }
                }
                break;
            }
            case testCmdExecutor:{
                // Test CmdExecutor
                bool isSupportSkipLog = fdp.consumeBool();
                HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
                HiviewDFX::HilogBuffer kmsgBuffer(isSupportSkipLog); // Use hilog buffer for test for kmsg
                HiviewDFX::LogCollector logCollector(hilogBuffer);
                HiviewDFX::CmdList cmdList;
                
                int cmdCount = fdp.consumeIntegralInRange<int>(0, maxCmdCount);
                for(int i=0; i< cmdCount; ++i) {
                    cmdList.push_back((IoctlCmd)fdp.consumeIntegral<uint8_t>());
                }

                std::string sockName = fdp.consumeRandomLengthString(maxSockNameLen);
                if (sockName.empty()) sockName = "fuzz_sock";
                HiviewDFX::CmdExecutor executor(logCollector, hilogBuffer, kmsgBuffer, cmdList, sockName);
                break;
            }
            case testLogCollector:{
                // Test LogCollector
                bool isSupportSkipLog = fdp.consumeBool();
                HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
                HiviewDFX::LogCollector logCollector(hilogBuffer);

                int opCount = fdp.consumeIntegralInRange<int>(0, maxCollectorOpCount);
                for(int i = 0; i < opCount; ++i) {
                    uint8_t op = fdp.consumeIntegralInRange<uint8_t>(0, maxCollectorOpType);
                    switch(op) {
                        case opInsertLog: { // InsertLogToBuffer
                            uint16_t tagLen = fdp.consumeIntegralInRange<uint16_t>(1, MAX_TAG_LEN);
                            uint16_t contentLen = fdp.consumeIntegralInRange<uint16_t>(1, maxCollectorContentLen);
                            size_t totalLen = sizeof(HilogMsg) + tagLen + contentLen;
                            std::vector<uint8_t> buf(totalLen);
                            HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                            msg->len = totalLen;
                            msg->version = 0;
                            msg->type = fdp.consumeIntegral<uint16_t>();
                            msg->level = fdp.consumeIntegral<uint16_t>();
                            msg->tagLen = tagLen;
                            msg->tv_sec = fdp.consumeIntegral<uint32_t>();
                            msg->tv_nsec = fdp.consumeIntegral<uint32_t>();
                            msg->mono_sec = fdp.consumeIntegral<uint32_t>();
                            msg->pid = fdp.consumeIntegral<uint32_t>();
                            msg->tid = fdp.consumeIntegral<uint32_t>();
                            msg->domain = fdp.consumeIntegral<uint32_t>();
                            
                            std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
                            buf[sizeof(HilogMsg) + tagLen - 1] = '\0';
                            buf[totalLen - 1] = '\0';

                            logCollector.InsertLogToBuffer(*msg);
                            break;
                        }
                        case opFlowControl: { // SetLogFlowControl
                            logCollector.SetLogFlowControl(fdp.consumeBool());
                            break;
                        }
                        case opDebuggable: { // SetDebuggable
                            logCollector.SetDebuggable(fdp.consumeBool());
                            break;
                        }
                    }
                }
                break;
            }
            case testServiceController:{
                // Test ServiceController
                bool isSupportSkipLog = fdp.consumeBool();
                HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
                HiviewDFX::HilogBuffer kmsgBuffer(isSupportSkipLog);
                HiviewDFX::LogCollector logCollector(hilogBuffer);
                
                int fds[2] = {-1, -1};
                if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) != 0) {
                    break;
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
                
                std::vector<uint8_t> data = fdp.consumeRemainingBytesAsVector<uint8_t>();
                if (!data.empty()) {
                    write(fds[1], data.data(), data.size());
                }
                
                std::this_thread::sleep_for(std::chrono::milliseconds(serviceCtrlHibernateMs));
                stopLoop = true;
                close(fds[1]); 
                if (serverThread.joinable()) {
                    serverThread.join();
                }
                break;
            }
            case testLogFilter:{
                // Test LogFilter
                HiviewDFX::LogFilter filter;
                memset_s(&filter, sizeof(HiviewDFX::LogFilter), 0, sizeof(HiviewDFX::LogFilter));
                filter.types = fdp.consumeIntegral<uint16_t>();
                filter.levels = fdp.consumeIntegral<uint16_t>();
                filter.blackDomain = fdp.consumeBool();
                filter.domainCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_DOMAINS);
                for(int k=0; k < filter.domainCount; ++k) filter.domains[k] = fdp.consumeIntegral<uint32_t>();
                
                filter.blackTag = fdp.consumeBool();
                filter.tagCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_TAGS);
                for(int k=0; k < filter.tagCount; ++k) {
                    std::string t = fdp.consumeRandomLengthString(MAX_TAG_LEN - 1);
                    strncpy_s(filter.tags[k], MAX_TAG_LEN, t.c_str(), MAX_TAG_LEN - 1);
                }

                filter.blackPid = fdp.consumeBool();
                filter.pidCount = fdp.consumeIntegralInRange<int>(0, MAX_PIDS);
                for(int k=0; k < filter.pidCount; ++k) filter.pids[k] = fdp.consumeIntegral<uint32_t>();

                std::string regex = fdp.consumeRandomLengthString(MAX_REGEX_STR_LEN - 1);
                strncpy_s(filter.regex, MAX_REGEX_STR_LEN, regex.c_str(), MAX_REGEX_STR_LEN - 1);
                
                filter.Print();
                break;
            }
            case testLogPersister:{
                // Test LogPersister
                HiviewDFX::LogPersister::Clear();
                bool isSupportSkipLog = fdp.consumeBool();
                HiviewDFX::HilogBuffer hilogBuffer(isSupportSkipLog);
                
                std::shared_ptr<HiviewDFX::LogPersister> persister = HiviewDFX::LogPersister::CreateLogPersister(hilogBuffer);
                if (persister) {
                    HiviewDFX::PersistRecoveryInfo info;
                    memset_s(&info, sizeof(info), 0, sizeof(info));
                    info.index = 0;
                    info.msg.compressAlg = 0;
                    std::string p = "fuzz_log";
                    strncpy_s(info.msg.filePath, FILE_PATH_MAX_LEN, p.c_str(), FILE_PATH_MAX_LEN - 1);
                    info.msg.fileSize = fdp.consumeIntegralInRange<uint32_t>(minFileSize, maxFileSize);
                    info.msg.fileNum = fdp.consumeIntegralInRange<uint32_t>(minFileNum, maxFileNum);
                    info.msg.jobId = fdp.consumeIntegral<uint32_t>();
                    
                    persister->Init(info, false);
                    persister->Start();
                    
                    size_t totalLen = sizeof(HilogMsg) + persisterTagLen + msgExtraBuffer;
                    std::vector<uint8_t> buf(totalLen);
                    HilogMsg* msg = reinterpret_cast<HilogMsg*>(buf.data());
                    msg->len = totalLen;
                    msg->tagLen = persisterTagLen;
                    msg->level = 1;
                    msg->type = 1;
                    std::fill(buf.begin() + sizeof(HilogMsg), buf.end(), 'A');
                    buf[totalLen-1] = 0;
                    bool isFull = false;
                    hilogBuffer.Insert(*msg, isFull);
                    
                    std::this_thread::sleep_for(std::chrono::milliseconds(persisterHibernateMs));
                    HiviewDFX::LogPersistQueryResult result;
                    persister->FillInfo(result);
                    persister->Stop();
                    persister->Deinit();
                }
                break;
            }
            case testLogPersisterRotator:{
                // Test LogPersisterRotator
                uint8_t length = fdp.consumeIntegralInRange<uint8_t>(1, maxPathLen);
                std::string logsPath = fdp.consumeRandomLengthString(length);
                uint32_t id = fdp.consumeIntegral<uint32_t>();
                uint32_t maxFiles = fdp.consumeIntegralInRange<uint32_t>(1, maxRotatorFiles);
                std::string suffix = fdp.consumeRandomLengthString(maxSuffixLen);
                
                HiviewDFX::LogPersisterRotator rotator(logsPath, id, maxFiles, suffix);
                
                int opCount = fdp.consumeIntegralInRange<int>(0, maxRotatorOpCount);
                for(int i = 0; i < opCount; ++i) {
                    uint8_t op = fdp.consumeIntegralInRange<uint8_t>(0, maxRotatorOpType);
                    switch(op) {
                        case opInit: { // Init
                            HiviewDFX::PersistRecoveryInfo info;
                            memset_s(&info, sizeof(info), 0, sizeof(info));
                            info.index = fdp.consumeIntegral<uint32_t>();
                            info.msg.compressAlg = fdp.consumeIntegral<uint16_t>();
                            std::string p = fdp.consumeRandomLengthString(FILE_PATH_MAX_LEN - 1);
                            strncpy_s(info.msg.filePath, FILE_PATH_MAX_LEN, p.c_str(), FILE_PATH_MAX_LEN - 1);
                            info.msg.fileSize = fdp.consumeIntegral<uint32_t>();
                            info.msg.fileNum = fdp.consumeIntegral<uint32_t>();
                            info.msg.jobId = fdp.consumeIntegral<uint32_t>();
                            
                            // Fill LogFilter
                            HiviewDFX::LogFilter& filter = info.msg.filter;
                            filter.types = fdp.consumeIntegral<uint16_t>();
                            filter.levels = fdp.consumeIntegral<uint16_t>();
                            filter.blackDomain = fdp.consumeBool();
                            filter.domainCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_DOMAINS);
                            for(int k=0; k < filter.domainCount; ++k) filter.domains[k] = fdp.consumeIntegral<uint32_t>();
                            
                            filter.blackTag = fdp.consumeBool();
                            filter.tagCount = fdp.consumeIntegralInRange<uint8_t>(0, MAX_TAGS);
                            for(int k=0; k < filter.tagCount; ++k) {
                                std::string t = fdp.consumeRandomLengthString(MAX_TAG_LEN - 1);
                                strncpy_s(filter.tags[k], MAX_TAG_LEN, t.c_str(), MAX_TAG_LEN - 1);
                            }

                            filter.blackPid = fdp.consumeBool();
                            filter.pidCount = fdp.consumeIntegralInRange<int>(0, MAX_PIDS);
                            for(int k=0; k < filter.pidCount; ++k) filter.pids[k] = fdp.consumeIntegral<uint32_t>();
                            
                            rotator.Init(info, fdp.consumeBool());
                            break;
                        }
                        case opInput: { // Input
                            std::string data = fdp.consumeRandomLengthString(maxRotatorDataLen);
                            rotator.Input(data.c_str(), data.length());
                            break;
                        }
                        case opFinish: { // FinishInput
                            rotator.FinishInput();
                            break;
                        }
                        case opSetIndex: { // SetFileIndex
                             rotator.SetFileIndex(fdp.consumeIntegral<uint32_t>(), fdp.consumeBool());
                             break;
                        }
                    }
                }
                break;
            }
            case testLogKmsg:{
                // Test LogKmsg
                static HiviewDFX::HilogBuffer* sharedBuffer = nullptr;
                if (!sharedBuffer) {
                    sharedBuffer = new HiviewDFX::HilogBuffer(false);
                    sharedBuffer->InitBuffHead();
                    sharedBuffer->InitBuffLen();
                }
                
                HiviewDFX::LogKmsg& logKmsg = HiviewDFX::LogKmsg::GetInstance(*sharedBuffer);
                
                int opCount = fdp.consumeIntegralInRange<int>(0, maxKmsgOpCount);
                for(int i = 0; i < opCount; ++i) {
                    uint8_t op = fdp.consumeIntegralInRange<uint8_t>(0, maxKmsgOpType);
                    switch(op) {
                        case opStartStop: { // Start and Stop
                             logKmsg.Start();
                             logKmsg.Stop();
                             break;
                        }
                        case opReadKmsg: { // LinuxReadOneKmsg
                             HiviewDFX::KmsgParser parser;
                             logKmsg.LinuxReadOneKmsg(parser);
                             break;
                        }
                        default:
                             break;
                    }
                }
                break;
            }
            case testKmsgParser:{
                // Test KmsgParser
                std::vector<char> kmsgBuffer = fdp.consumeRemainingBytesAsVector<char>();
                if (kmsgBuffer.empty()) {
                    std::string dummy = "<6>[    0.000000] Test kernel log message";
                    kmsgBuffer.assign(dummy.begin(), dummy.end());
                }
                HiviewDFX::KmsgParser::ParseKmsg(kmsgBuffer);
                break;
            }
            case testLogCompress:{
                // Test LogCompress
                uint16_t typeVal = fdp.consumeIntegral<uint16_t>();
                HiviewDFX::LogCompress::CompressType2Str(typeVal);
                
                std::string typeStr = fdp.consumeRandomLengthString(maxCompressTypeLen);
                HiviewDFX::LogCompress::Str2CompressType(typeStr);

                HiviewDFX::LogPersisterBuffer inBuf;
                memset_s(inBuf.content, sizeof(inBuf.content), 0, sizeof(inBuf.content));
                
                size_t maxLen = MAX_PERSISTER_BUFFER_SIZE;
                std::string rawData = fdp.consumeBytesAsString(maxLen);
                
                if (rawData.length() > 0) {
                    size_t copyLen = std::min((size_t)MAX_PERSISTER_BUFFER_SIZE, rawData.length());
                    memcpy_s(inBuf.content, MAX_PERSISTER_BUFFER_SIZE, rawData.data(), copyLen);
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
                break;
            }
            case testLogDomains:{
                // Test LogDomains
                uint16_t type = fdp.consumeIntegral<uint16_t>();
                uint32_t domain = fdp.consumeIntegral<uint32_t>();
                HiviewDFX::IsValidDomain((LogType)type, domain);
                break;
            }
            case testLogStats:{
                // Test LogStats
                HiviewDFX::LogStats stats;
                
                int opCount = fdp.consumeIntegralInRange<int>(0, maxStatsOpCount);
                for(int i = 0; i < opCount; ++i) {
                    uint8_t op = fdp.consumeIntegralInRange<uint8_t>(0, maxStatsOpType);
                    switch(op) {
                        case opStatsCount: { // Count
                            HiviewDFX::StatsInfo info;
                            info.level = fdp.consumeIntegral<uint16_t>();
                            info.type = fdp.consumeIntegral<uint16_t>();
                            info.len = fdp.consumeIntegral<uint16_t>();
                            info.dropped = fdp.consumeIntegral<uint16_t>();
                            info.domain = fdp.consumeIntegral<uint32_t>();
                            info.pid = fdp.consumeIntegral<uint32_t>();
                            info.tv_sec = fdp.consumeIntegral<uint32_t>();
                            info.tv_nsec = fdp.consumeIntegral<uint32_t>();
                            info.mono_sec = fdp.consumeIntegral<uint32_t>();
                            info.tag = fdp.consumeRandomLengthString(maxStatsTagLen);
                            stats.Count(info);
                            break;
                        }
                        case opStatsReset: { // Reset & Print
                            if (fdp.consumeBool()) stats.Reset();
                            stats.Print();
                            break;
                        }
                        case opStatsGet: { // Getters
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
                break;
            }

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

