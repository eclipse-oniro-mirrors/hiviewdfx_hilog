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

#include "hilogservice_fuzzer.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>
#include <sys/socket.h>
#include <unistd.h>

#include "cmd_executor.h"
#include "../common/hilogd_fuzz_util.h"
#include "log_buffer.h"
#include "log_collector.h"
#include "service_controller.h"
#include "socket.h"

namespace OHOS {
using namespace FuzzUtil;

    void TestServiceController(FuzzDataProvider& fdp)
    {
        constexpr int serviceCtrlHibernateMs = 10;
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
        std::thread serverThread(
            [&serviceController, &stopLoop, &cmdList]() {
                serviceController.CommunicationLoop(stopLoop, cmdList);
            }
        );

        std::vector<uint8_t> data = fdp.ConsumeRemainingBytesAsVector<uint8_t>();
        if (!data.empty()) {
            write(fds[1], data.data(), data.size());
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(serviceCtrlHibernateMs));
        stopLoop = true;
        close(fds[1]);
        if (serverThread.joinable()) {
            serverThread.join();
        }
    }

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }
    FuzzUtil::FuzzDataProvider fdp(data, size);
    OHOS::TestServiceController(fdp);
    return 0;
}
